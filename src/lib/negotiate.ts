import type { FetchLike } from '@modelcontextprotocol/client'
import { isReplayable } from './header-command'

/**
 * Kerberos sign-in for servers that answer 401 with `WWW-Authenticate: Negotiate` (RFC 4559), as
 * an intranet server behind Windows authentication does.
 *
 * Node.js cannot ask the operating system for a Kerberos ticket on its own, so until now the only
 * way to reach such a server was `--header-command` running `curl --negotiate`. With `--negotiate`
 * the ticket comes from the OS directly - SSPI on Windows, GSSAPI elsewhere - through the optional
 * `kerberos` package, which is loaded only when the flag is given.
 *
 * Kerberos only. The SSPI "Negotiate" package can fall back to NTLM, but NTLM takes several round
 * trips on one connection, which `fetch` cannot promise; a server that wants it still needs curl.
 */

type Logger = (message: string, ...rest: unknown[]) => void

/** Makes a fresh SPNEGO token for a server. The token is the credential: it is never logged. */
export type NegotiateTokenSource = (serverUrl: string) => Promise<string>

/** The part of the `kerberos` package used here. */
interface KerberosModule {
  GSS_MECH_OID_SPNEGO: number
  initializeClient(service: string, options: { mechOID: number }): Promise<{ step(challenge: string): Promise<string> }>
}

/** The service principal for a server: `HTTP/host` for SSPI on Windows, `HTTP@host` for GSSAPI elsewhere. */
export function servicePrincipalName(serverUrl: string, platform: NodeJS.Platform = process.platform): string {
  const host = new URL(serverUrl).hostname
  return platform === 'win32' ? `HTTP/${host}` : `HTTP@${host}`
}

/** Whether a `WWW-Authenticate` value offers the Negotiate scheme, alone or among other challenges. */
export function offersNegotiate(header: string | null): boolean {
  return header !== null && /(?:^|,)\s*Negotiate(?:\s|,|$)/i.test(header)
}

/**
 * Loads the `kerberos` package and returns a source of tokens from it. A failure here is fatal to
 * the caller, so a missing package stops the start rather than surfacing as a refused request.
 *
 * @param importModule How to load a package by name; replaced in tests
 */
export async function loadKerberosTokenSource(
  importModule: (name: string) => Promise<unknown> = (name) => import(name),
): Promise<NegotiateTokenSource> {
  let kerberos: KerberosModule
  try {
    // A variable, so neither the bundler nor the type checker goes looking for a package that is
    // optional and usually absent
    const loaded = (await importModule('kerberos')) as KerberosModule & { default?: KerberosModule }
    kerberos = loaded.default ?? loaded
  } catch (error) {
    throw new Error(
      `--negotiate needs the optional 'kerberos' package, which could not be loaded (${(error as Error).message}). ` +
        'Install it next to mcp-remote, for example: npx -p mcp-remote -p kerberos mcp-remote <url> --negotiate',
      { cause: error },
    )
  }

  return async (serverUrl) => {
    const spn = servicePrincipalName(serverUrl)
    try {
      const client = await kerberos.initializeClient(spn, { mechOID: kerberos.GSS_MECH_OID_SPNEGO })
      return await client.step('')
    } catch (error) {
      throw new Error(`no Kerberos ticket for ${spn}: ${(error as Error).message}`, { cause: error })
    }
  }
}

function withAuthorization(init: RequestInit | undefined, token: string): RequestInit {
  const headers = new Headers(init?.headers)
  headers.set('Authorization', `Negotiate ${token}`)
  return { ...init, headers }
}

function isNegotiateChallenge(response: Response): boolean {
  return response.status === 401 && offersNegotiate(response.headers.get('www-authenticate'))
}

/**
 * Wraps a fetch so a 401 from the MCP server that offers Negotiate is answered with a Kerberos
 * token, retrying the request once.
 *
 * Once the server has asked, later requests carry a fresh token from the start instead of being
 * refused once each. A request that already has an `Authorization` header - an OAuth access token,
 * one from `--header` - is left as it is, and so is any request to another origin: the same fetch
 * carries OAuth discovery, and a ticket for this server is no business of anyone else's.
 *
 * The server's own token on the final response (mutual authentication) is not checked; TLS is what
 * proves who the server is.
 */
export function withNegotiate(
  fetchFn: FetchLike,
  tokenFor: NegotiateTokenSource,
  { serverUrl, log = () => {} }: { serverUrl: string; log?: Logger },
): FetchLike {
  const serverOrigin = new URL(serverUrl).origin
  let preemptive = false

  const token = async (): Promise<string | undefined> => {
    try {
      return await tokenFor(serverUrl)
    } catch (error) {
      log(`--negotiate could not sign in: ${(error as Error).message}`)
      return undefined
    }
  }

  return (async (url: string | URL, init?: RequestInit) => {
    if (new URL(url.toString()).origin !== serverOrigin) return fetchFn(url, init)
    if (new Headers(init?.headers).has('authorization')) return fetchFn(url, init)

    const early = preemptive ? await token() : undefined
    const response = await fetchFn(url, early === undefined ? init : withAuthorization(init, early))
    if (!isNegotiateChallenge(response)) return response

    if (!preemptive) log('Remote server asked for Negotiate; signing in with Kerberos')
    preemptive = true
    // A streamed body was spent on the first attempt. The next request will carry a token from the start.
    if (!isReplayable(init?.body)) return response

    const retryToken = await token()
    if (retryToken === undefined) return response

    await response.body?.cancel().catch(() => {})
    const retried = await fetchFn(url, withAuthorization(init, retryToken))
    if (retried.status === 401) log('Remote server refused the Kerberos ticket')
    return retried
  }) as FetchLike
}
