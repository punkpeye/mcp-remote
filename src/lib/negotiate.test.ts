import { describe, it, expect, vi } from 'vitest'
import type { FetchLike } from '@modelcontextprotocol/client'
import { loadKerberosTokenSource, normalizeServicePrincipalName, offersNegotiate, servicePrincipalName, withNegotiate } from './negotiate'

const SERVER = 'https://mcp.example.com/mcp'

/** The `Authorization` a request was sent with, if any. */
const sentAuthorization = (fetchFn: ReturnType<typeof vi.fn>, call: number) =>
  new Headers((fetchFn.mock.calls[call][1] as RequestInit | undefined)?.headers).get('authorization')

/** A fetch that answers each request with the next response in `answers`, then 200. */
function answering(...answers: Array<{ status: number; challenge?: string }>) {
  return vi.fn(async (_url: string | URL, _init?: RequestInit) => {
    const next = answers.shift() ?? { status: 200 }
    const headers = next.challenge === undefined ? undefined : { 'WWW-Authenticate': next.challenge }
    return new Response('', { status: next.status, headers })
  })
}

const NEGOTIATE_401 = { status: 401, challenge: 'Negotiate' }

/** A token source that hands out `ticket-1`, `ticket-2`, and so on. */
function tickets() {
  let issued = 0
  return vi.fn(async (_serverUrl: string) => `ticket-${++issued}`)
}

function wrap(fetchFn: ReturnType<typeof answering>, tokenFor: (serverUrl: string) => Promise<string>, log = vi.fn()) {
  return withNegotiate(fetchFn as unknown as FetchLike, tokenFor, { serverUrl: SERVER, log })
}

describe('Feature: Recognising a Negotiate challenge', () => {
  it('Scenario: Negotiate alone, first, last, or with a token, is recognised', () => {
    expect(offersNegotiate('Negotiate')).toBe(true)
    expect(offersNegotiate('negotiate abc==')).toBe(true)
    expect(offersNegotiate('Negotiate, NTLM')).toBe(true)
    expect(offersNegotiate('Bearer realm="x", Negotiate')).toBe(true)
  })

  it('Scenario: Other schemes, and words that only start like it, are not', () => {
    expect(offersNegotiate(null)).toBe(false)
    expect(offersNegotiate('Bearer resource_metadata="https://x/"')).toBe(false)
    expect(offersNegotiate('NTLM')).toBe(false)
    expect(offersNegotiate('NegotiateX')).toBe(false)
  })
})

describe('Feature: Naming the service a ticket is for', () => {
  it('Scenario: SSPI on Windows wants HTTP/host, GSSAPI elsewhere wants HTTP@host, without the port', () => {
    expect(servicePrincipalName('https://node01.corp.example:8443/mcp', 'win32')).toBe('HTTP/node01.corp.example')
    expect(servicePrincipalName('https://node01.corp.example:8443/mcp', 'linux')).toBe('HTTP@node01.corp.example')
    expect(servicePrincipalName('https://node01.corp.example/mcp', 'darwin')).toBe('HTTP@node01.corp.example')
  })

  it('Scenario: A name given with --negotiate-spn is accepted in either form and put in the platform form', () => {
    // As copied from `setspn -L`, then used on a Mac, and the other way round
    expect(normalizeServicePrincipalName('HTTP/web01.corp.example', 'darwin')).toBe('HTTP@web01.corp.example')
    expect(normalizeServicePrincipalName('HTTP@web01.corp.example', 'win32')).toBe('HTTP/web01.corp.example')
    expect(normalizeServicePrincipalName(' HTTP/web01.corp.example ', 'win32')).toBe('HTTP/web01.corp.example')
  })

  it('Scenario: A name that is not service and host is refused', () => {
    for (const bad of ['', 'web01.corp.example', 'HTTP/', 'HTTP/web01@CORP.EXAMPLE', 'HTTP/a b']) {
      expect(() => normalizeServicePrincipalName(bad, 'linux')).toThrow(/service\/host or service@host/)
    }
  })
})

describe('Feature: Loading the kerberos package', () => {
  it('Scenario: A missing package is fatal, and says how to install it', async () => {
    const importModule = vi.fn().mockRejectedValue(new Error("Cannot find package 'kerberos'"))
    await expect(loadKerberosTokenSource({ importModule })).rejects.toThrow(/npx -p mcp-remote -p kerberos/)
  })

  it('Scenario: A token is one SPNEGO step for the server, from the CommonJS default export', async () => {
    const step = vi.fn().mockResolvedValue('YIIGhgYGKwYBBQUCoIIGejCCBnag')
    const initializeClient = vi.fn().mockResolvedValue({ step })
    const importModule = vi.fn().mockResolvedValue({ default: { GSS_MECH_OID_SPNEGO: 6, initializeClient } })

    const tokenFor = await loadKerberosTokenSource({ importModule })

    await expect(tokenFor(SERVER)).resolves.toBe('YIIGhgYGKwYBBQUCoIIGejCCBnag')
    expect(initializeClient).toHaveBeenCalledWith(servicePrincipalName(SERVER), { mechOID: 6 })
    expect(step).toHaveBeenCalledWith('')
  })

  it('Scenario: A service principal from --negotiate-spn is used instead of the URL host', async () => {
    // A load balancer or DNS alias in front of a service registered under its own name
    const initializeClient = vi.fn().mockResolvedValue({ step: vi.fn().mockResolvedValue('token') })
    const tokenFor = await loadKerberosTokenSource({
      spn: 'HTTP@web01.corp.example',
      importModule: async () => ({ GSS_MECH_OID_SPNEGO: 6, initializeClient }),
    })

    await tokenFor('https://mcp.corp.example/mcp')

    expect(initializeClient).toHaveBeenCalledWith('HTTP@web01.corp.example', { mechOID: 6 })
  })

  it('Scenario: No ticket names the service it was for', async () => {
    const initializeClient = vi.fn().mockRejectedValue(new Error('SEC_E_TARGET_UNKNOWN'))
    const tokenFor = await loadKerberosTokenSource({ importModule: async () => ({ GSS_MECH_OID_SPNEGO: 6, initializeClient }) })

    await expect(tokenFor(SERVER)).rejects.toThrow(`no Kerberos ticket for ${servicePrincipalName(SERVER)}: SEC_E_TARGET_UNKNOWN`)
  })
})

describe('Feature: Answering a Negotiate challenge', () => {
  it('Scenario: Nothing is asked of Kerberos until the server asks for it', async () => {
    const fetchFn = answering({ status: 200 })
    const tokenFor = tickets()

    const response = await wrap(fetchFn, tokenFor)(SERVER, { method: 'POST', body: '{}' })

    expect(response.status).toBe(200)
    expect(tokenFor).not.toHaveBeenCalled()
    expect(sentAuthorization(fetchFn, 0)).toBeNull()
  })

  it('Scenario: A 401 offering Negotiate is retried once with a ticket', async () => {
    const fetchFn = answering(NEGOTIATE_401, { status: 200 })

    const response = await wrap(fetchFn, tickets())(SERVER, { method: 'POST', body: '{"jsonrpc":"2.0"}' })

    expect(response.status).toBe(200)
    expect(fetchFn).toHaveBeenCalledTimes(2)
    expect(sentAuthorization(fetchFn, 1)).toBe('Negotiate ticket-1')
  })

  it('Scenario: Once asked, later requests carry a fresh ticket from the start', async () => {
    const fetchFn = answering(NEGOTIATE_401, { status: 200 }, { status: 200 })
    const wrapped = wrap(fetchFn, tickets())

    await wrapped(SERVER, { method: 'POST', body: '{}' })
    await wrapped(SERVER, { method: 'POST', body: '{}' })

    // A ticket is good for one context, so each request gets its own rather than replaying one
    expect(fetchFn).toHaveBeenCalledTimes(3)
    expect(sentAuthorization(fetchFn, 2)).toBe('Negotiate ticket-2')
  })

  it('Scenario: A refused ticket is retried once with a new one, then the 401 is handed back', async () => {
    const fetchFn = answering(NEGOTIATE_401, NEGOTIATE_401)
    const log = vi.fn()

    const response = await wrap(fetchFn, tickets(), log)(SERVER, { method: 'POST', body: '{}' })

    expect(response.status).toBe(401)
    expect(fetchFn).toHaveBeenCalledTimes(2)
    expect(log).toHaveBeenCalledWith('Remote server refused the Kerberos ticket')
  })

  it('Scenario: A 401 that does not offer Negotiate is left for OAuth', async () => {
    const fetchFn = answering({ status: 401, challenge: 'Bearer resource_metadata="https://mcp.example.com/.well-known/x"' })
    const tokenFor = tickets()

    const response = await wrap(fetchFn, tokenFor)(SERVER, { method: 'POST', body: '{}' })

    expect(response.status).toBe(401)
    expect(fetchFn).toHaveBeenCalledTimes(1)
    expect(tokenFor).not.toHaveBeenCalled()
  })

  it('Scenario: A request that already carries a credential is sent as it is', async () => {
    const fetchFn = answering(NEGOTIATE_401)
    const tokenFor = tickets()

    // As after an OAuth sign-in, or with an Authorization from --header
    const response = await wrap(fetchFn, tokenFor)(SERVER, { headers: { Authorization: 'Bearer from-oauth' } })

    expect(response.status).toBe(401)
    expect(sentAuthorization(fetchFn, 0)).toBe('Bearer from-oauth')
    expect(tokenFor).not.toHaveBeenCalled()
  })

  it('Scenario: Requests to another origin never get a ticket', async () => {
    const fetchFn = answering(NEGOTIATE_401)
    const tokenFor = tickets()

    await wrap(fetchFn, tokenFor)('https://login.example.org/token', { method: 'POST' })

    expect(tokenFor).not.toHaveBeenCalled()
    expect(fetchFn).toHaveBeenCalledTimes(1)
  })

  it('Scenario: No ticket available hands back the 401, and says why', async () => {
    const fetchFn = answering(NEGOTIATE_401)
    const log = vi.fn()
    const tokenFor = vi.fn().mockRejectedValue(new Error('no Kerberos ticket for HTTP/mcp.example.com: SEC_E_NO_CREDENTIALS'))

    const response = await wrap(fetchFn, tokenFor, log)(SERVER, { method: 'POST', body: '{}' })

    expect(response.status).toBe(401)
    expect(fetchFn).toHaveBeenCalledTimes(1)
    expect(log).toHaveBeenCalledWith(expect.stringContaining('SEC_E_NO_CREDENTIALS'))
  })

  it('Scenario: A streamed body is not sent twice, but the next request starts with a ticket', async () => {
    const fetchFn = answering(NEGOTIATE_401, { status: 200 })
    const wrapped = wrap(fetchFn, tickets())
    const stream = new ReadableStream({ start: (controller) => controller.close() })

    const refused = await wrapped(SERVER, { method: 'POST', body: stream, duplex: 'half' } as RequestInit)
    const next = await wrapped(SERVER, { method: 'POST', body: '{}' })

    expect(refused.status).toBe(401)
    expect(next.status).toBe(200)
    expect(sentAuthorization(fetchFn, 1)).toBe('Negotiate ticket-1')
  })
})
