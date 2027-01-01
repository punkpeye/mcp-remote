import { describe, it, expect, vi } from 'vitest'
import type { FetchLike } from '@modelcontextprotocol/client'
import { createHeaderCommand, parseHeaderCommandOutput, runHeaderCommand, withHeaderCommand } from './header-command'

const SERVER = 'https://mcp.example.com/mcp'

/** A shell command that prints `text`. `\n` in it becomes a newline in the output. */
const printing = (text: string) => `node -e "process.stdout.write('${text}')"`

/** Headers a request was sent with, as a plain object. */
const sentHeaders = (fetchFn: ReturnType<typeof vi.fn>, call: number) =>
  (fetchFn.mock.calls[call][1] as RequestInit).headers as Record<string, string>

/** A fetch that answers each request with the next status in `statuses`. */
function answering(...statuses: number[]) {
  return vi.fn(async () => new Response('', { status: statuses.shift() ?? 200 }))
}

describe('Feature: Reading the headers a command printed', () => {
  it('Scenario: Name: value lines are read the way a header file is', () => {
    const output = ['# from the SSO helper', 'Authorization: Bearer abc', '', 'X-Tenant:acme'].join('\n')
    expect(parseHeaderCommandOutput(output)).toEqual({ Authorization: 'Bearer abc', 'X-Tenant': 'acme' })
  })

  it('Scenario: A JSON object of strings is read too', () => {
    expect(parseHeaderCommandOutput('{"Authorization":"Bearer abc"}')).toEqual({ Authorization: 'Bearer abc' })
  })

  it('Scenario: A later header replaces an earlier one regardless of case, in either form', () => {
    expect(parseHeaderCommandOutput('authorization: Bearer old\nAuthorization: Bearer new')).toEqual({ Authorization: 'Bearer new' })
    expect(parseHeaderCommandOutput('{"authorization":"Bearer old","Authorization":"Bearer new"}')).toEqual({
      Authorization: 'Bearer new',
    })
  })

  it('Scenario: A JSON value that is not a string is refused, naming only the header', () => {
    expect(() => parseHeaderCommandOutput('{"Authorization":42}')).toThrow(/'Authorization'/)
  })

  it('Scenario: Output with no headers in it is refused', () => {
    expect(() => parseHeaderCommandOutput('# nothing here\n')).toThrow(/printed no headers/)
  })

  it('Scenario: A malformed line is reported by its number, never its content', () => {
    const warn = vi.fn()
    const headers = parseHeaderCommandOutput('Authorization Bearer secret-token\nX-Ok: fine', warn)

    expect(headers).toEqual({ 'X-Ok': 'fine' })
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('line 1'))
    expect(warn.mock.calls.flat().join(' ')).not.toContain('secret-token')
  })
})

describe('Feature: Running the command', () => {
  it('Scenario: The command runs through the shell and is told which server it is for', async () => {
    const command = `node -e "process.stdout.write('X-Server: ' + process.env.MCP_REMOTE_SERVER_URL)"`
    await expect(runHeaderCommand(command, { timeoutMs: 20_000, serverUrl: SERVER })).resolves.toEqual({ 'X-Server': SERVER })
  })

  it('Scenario: A command that fails says how, without echoing what it printed', async () => {
    const command = `node -e "process.stdout.write('Authorization: Bearer leaked-token'); process.exit(3)"`
    const failure = runHeaderCommand(command, { timeoutMs: 20_000, serverUrl: SERVER })

    await expect(failure).rejects.toThrow(/exited with code 3/)
    await expect(failure).rejects.not.toThrow(/leaked-token/)
  })

  it('Scenario: A command that does not finish is stopped', async () => {
    const command = `node -e "setTimeout(() => {}, 20000)"`
    await expect(runHeaderCommand(command, { timeoutMs: 300, serverUrl: SERVER })).rejects.toThrow(/did not finish within/)
  })

  it('Scenario: Escapes in the command become newlines in what it prints', async () => {
    await expect(runHeaderCommand(printing('A: 1\\nB: 2'), { timeoutMs: 20_000, serverUrl: SERVER })).resolves.toEqual({ A: '1', B: '2' })
  })
})

describe('Feature: Refreshing the headers', () => {
  it('Scenario: Requests refused together run the command once', async () => {
    let resolveRun!: (headers: Record<string, string>) => void
    const run = vi.fn(() => new Promise<Record<string, string>>((resolve) => (resolveRun = resolve)))
    const command = createHeaderCommand({ Authorization: 'Bearer old' }, run)

    const refreshes = [command.refresh(0), command.refresh(0), command.refresh(0)]
    resolveRun({ Authorization: 'Bearer new' })
    await Promise.all(refreshes)

    expect(run).toHaveBeenCalledTimes(1)
    expect(command.headers()).toEqual({ Authorization: 'Bearer new' })
  })

  it('Scenario: A request sent before a refresh finished reuses it rather than running the command again', async () => {
    const run = vi.fn().mockResolvedValue({ Authorization: 'Bearer new' })
    const command = createHeaderCommand({ Authorization: 'Bearer old' }, run)

    await command.refresh(0)
    // This request went out with the old headers, before the refresh above had finished
    await command.refresh(0)

    expect(run).toHaveBeenCalledTimes(1)
  })
})

describe('Feature: Sending the headers to the MCP server', () => {
  it('Scenario: Requests to the server carry the command headers, replacing a --header of the same name', async () => {
    const fetchFn = answering(200)
    const command = createHeaderCommand({ Authorization: 'Bearer from-command' }, vi.fn())
    const wrapped = withHeaderCommand(fetchFn as unknown as FetchLike, command, {
      serverUrl: SERVER,
      staticHeaders: { Authorization: 'Bearer from-flag' },
    })

    await wrapped(SERVER, { headers: { Authorization: 'Bearer from-flag', 'X-Other': 'kept' } })

    expect(sentHeaders(fetchFn, 0)).toEqual({ Authorization: 'Bearer from-command', 'X-Other': 'kept' })
  })

  it('Scenario: Requests to another origin are sent as they are', async () => {
    const fetchFn = answering(401)
    const run = vi.fn()
    const command = createHeaderCommand({ Authorization: 'Bearer from-command' }, run)
    const wrapped = withHeaderCommand(fetchFn as unknown as FetchLike, command, { serverUrl: SERVER, staticHeaders: {} })
    const init = { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }

    const response = await wrapped('https://login.example.org/token', init)

    // The credential is for the MCP server alone, and a refusal elsewhere is not its to fix
    expect(fetchFn).toHaveBeenCalledWith('https://login.example.org/token', init)
    expect(response.status).toBe(401)
    expect(run).not.toHaveBeenCalled()
  })

  it('Scenario: A header the SDK set for this request is left alone', async () => {
    const fetchFn = answering(200)
    const command = createHeaderCommand({ Authorization: 'Bearer from-command' }, vi.fn())
    const wrapped = withHeaderCommand(fetchFn as unknown as FetchLike, command, { serverUrl: SERVER, staticHeaders: {} })

    // As after an OAuth sign-in, when the SDK adds the token it holds
    await wrapped(SERVER, { headers: { Authorization: 'Bearer from-oauth' } })

    expect(sentHeaders(fetchFn, 0)).toEqual({ Authorization: 'Bearer from-oauth' })
  })

  it('Scenario: A 401 runs the command again and retries once with what it printed', async () => {
    const fetchFn = answering(401, 200)
    const command = createHeaderCommand({ Authorization: 'Bearer expired' }, vi.fn().mockResolvedValue({ Authorization: 'Bearer fresh' }))
    const wrapped = withHeaderCommand(fetchFn as unknown as FetchLike, command, { serverUrl: SERVER, staticHeaders: {} })

    const response = await wrapped(SERVER, { method: 'POST', body: '{"jsonrpc":"2.0"}' })

    expect(response.status).toBe(200)
    expect(fetchFn).toHaveBeenCalledTimes(2)
    expect(sentHeaders(fetchFn, 1)).toEqual({ Authorization: 'Bearer fresh' })
  })

  it('Scenario: A second 401 is handed back rather than retried again', async () => {
    const fetchFn = answering(401, 401)
    const run = vi.fn().mockResolvedValue({ Authorization: 'Bearer still-refused' })
    const command = createHeaderCommand({ Authorization: 'Bearer expired' }, run)
    const wrapped = withHeaderCommand(fetchFn as unknown as FetchLike, command, { serverUrl: SERVER, staticHeaders: {} })

    const response = await wrapped(SERVER, { method: 'POST', body: '{}' })

    expect(response.status).toBe(401)
    expect(fetchFn).toHaveBeenCalledTimes(2)
    expect(run).toHaveBeenCalledTimes(1)
  })

  it('Scenario: A command that fails on refresh hands back the original 401', async () => {
    const fetchFn = answering(401)
    const log = vi.fn()
    const command = createHeaderCommand({ Authorization: 'Bearer expired' }, vi.fn().mockRejectedValue(new Error('no ticket')))
    const wrapped = withHeaderCommand(fetchFn as unknown as FetchLike, command, { serverUrl: SERVER, staticHeaders: {}, log })

    const response = await wrapped(SERVER, { method: 'POST', body: '{}' })

    expect(response.status).toBe(401)
    expect(fetchFn).toHaveBeenCalledTimes(1)
    expect(log).toHaveBeenCalledWith(expect.stringContaining('no ticket'))
  })

  it('Scenario: A request whose body is a stream is not retried, since it cannot be sent twice', async () => {
    const fetchFn = answering(401)
    const run = vi.fn()
    const command = createHeaderCommand({ Authorization: 'Bearer expired' }, run)
    const wrapped = withHeaderCommand(fetchFn as unknown as FetchLike, command, { serverUrl: SERVER, staticHeaders: {} })

    const response = await wrapped(SERVER, { method: 'POST', body: new ReadableStream() })

    expect(response.status).toBe(401)
    expect(run).not.toHaveBeenCalled()
  })
})
