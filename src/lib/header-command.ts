import { exec } from 'node:child_process'
import type { FetchLike } from '@modelcontextprotocol/client'

/**
 * Headers produced by a command the user names with `--header-command`, rather than fixed at start.
 *
 * `--header` and `--header-file` are read once, so a short-lived credential - a token minted by an
 * SSO helper, a vault lease, a Kerberos-backed exchange - stops working the moment it expires, and
 * the only way to recover is to restart the client. The command is run at startup and again when
 * the server answers 401, and the request is retried once with what it printed the second time.
 */

/** How long the command may run before it is treated as failed, unless `--header-command-timeout` says otherwise. */
export const DEFAULT_HEADER_COMMAND_TIMEOUT_MS = 30_000

/** Enough for any set of headers; output beyond this is a command printing something else. */
const MAX_OUTPUT_BYTES = 64 * 1024

type Logger = (message: string, ...rest: unknown[]) => void

/** Splits `Name: value` into its parts, or undefined if it is not that shape. */
export function parseHeaderLine(line: string): { name: string; value: string } | undefined {
  const match = line.match(/^([A-Za-z0-9_-]+):\s*(.*)$/)
  return match ? { name: match[1], value: match[2] } : undefined
}

/**
 * Sets a header, replacing any earlier entry whose name differs only in case.
 *
 * Header names are case-insensitive: with both spellings kept, `fetch` sends the two values joined
 * into one, which for `Authorization` is a credential the server refuses.
 */
export function setHeader(headers: Record<string, string>, name: string, value: string): void {
  const lower = name.toLowerCase()
  for (const existing of Object.keys(headers)) {
    if (existing !== name && existing.toLowerCase() === lower) delete headers[existing]
  }
  headers[name] = value
}

/**
 * Reads the headers a command printed: a JSON object of string values, or one `Name: value` per
 * line with `#` starting a comment - the same lines `--header-file` accepts.
 *
 * Nothing the command printed is ever quoted back, in an error or a warning. The output is the
 * credential; a line that failed to parse is named by its number only.
 */
export function parseHeaderCommandOutput(output: string, warn: Logger = () => {}): Record<string, string> {
  const trimmed = output.trim()
  const headers: Record<string, string> = {}

  if (trimmed.startsWith('{')) {
    let parsed: unknown
    try {
      parsed = JSON.parse(trimmed)
    } catch {
      throw new Error('--header-command printed something that starts like JSON but does not parse as JSON')
    }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('--header-command must print a JSON object of header names to string values')
    }
    for (const [name, value] of Object.entries(parsed)) {
      if (typeof value !== 'string') throw new Error(`--header-command printed a non-string value for header '${name}'`)
      if (!/^[A-Za-z0-9_-]+$/.test(name)) throw new Error('--header-command printed a header name that is not valid')
      setHeader(headers, name, value)
    }
  } else {
    trimmed.split(/\r?\n/).forEach((line, index) => {
      const content = line.trim()
      if (!content || content.startsWith('#')) return
      const parsed = parseHeaderLine(content)
      if (!parsed) {
        warn(`Warning: ignoring line ${index + 1} of the --header-command output, which is not in Name:Value form`)
        return
      }
      setHeader(headers, parsed.name, parsed.value)
    })
  }

  if (Object.keys(headers).length === 0) {
    throw new Error('--header-command printed no headers')
  }
  return headers
}

/**
 * Runs the command through the shell, as a `headersHelper` would, and parses what it printed.
 *
 * `MCP_REMOTE_SERVER_URL` is set for it, so one script can serve several servers. Its stderr is
 * passed to the debug log only: that is where a script explains itself, but it is also where a
 * script run with tracing on would echo the credential it just fetched.
 */
export async function runHeaderCommand(
  command: string,
  { timeoutMs, serverUrl, warn = () => {}, debug = () => {} }: { timeoutMs: number; serverUrl: string; warn?: Logger; debug?: Logger },
): Promise<Record<string, string>> {
  const stdout = await new Promise<string>((resolve, reject) => {
    exec(
      command,
      {
        timeout: timeoutMs,
        maxBuffer: MAX_OUTPUT_BYTES,
        windowsHide: true,
        env: { ...process.env, MCP_REMOTE_SERVER_URL: serverUrl },
      },
      (error, out, err) => {
        if (err) debug('--header-command stderr', { stderr: String(err) })
        if (!error) return resolve(String(out))
        // Typed as the exit code, but Node puts its own error codes, which are strings, here too
        const code = (error as { code?: unknown }).code
        if (code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
          return reject(new Error('--header-command printed more output than a set of headers could need'))
        }
        if (error.killed) return reject(new Error(`--header-command did not finish within ${timeoutMs / 1000} seconds`))
        reject(new Error(`--header-command exited with code ${code ?? 'unknown'}; run it on its own to see why`))
      },
    )
  })
  return parseHeaderCommandOutput(stdout, warn)
}

/** The current headers from `--header-command`, and the means to fetch new ones. */
export interface HeaderCommand {
  /** The headers the command printed most recently. */
  headers(): Record<string, string>
  /** Counts completed refreshes, so a caller can tell whether one finished after it last looked. */
  generation(): number
  /**
   * Runs the command again, unless a refresh has completed since `seenGeneration`.
   *
   * Several requests refused at once all ask for a refresh. The first runs the command, the rest
   * wait for that run, and a request that was sent before a refresh completed is simply retried
   * with its result rather than running the command again.
   */
  refresh(seenGeneration: number): Promise<void>
}

export function createHeaderCommand(initial: Record<string, string>, run: () => Promise<Record<string, string>>): HeaderCommand {
  let current = initial
  let completed = 0
  let inFlight: Promise<void> | null = null

  return {
    headers: () => current,
    generation: () => completed,
    refresh(seenGeneration) {
      if (seenGeneration < completed) return Promise.resolve()
      if (!inFlight) {
        inFlight = run()
          .then((headers) => {
            current = headers
            completed++
          })
          .finally(() => {
            inFlight = null
          })
      }
      return inFlight
    },
  }
}

/** Runs the command once, for the headers to start with. A failure here is fatal to the caller. */
export async function startHeaderCommand(
  command: string,
  options: { timeoutMs: number; serverUrl: string; warn?: Logger; debug?: Logger },
): Promise<HeaderCommand> {
  const run = () => runHeaderCommand(command, options)
  return createHeaderCommand(await run(), run)
}

/** The header shapes `fetch` accepts, including either `Headers` class. */
type HeaderSource = RequestInit['headers'] | undefined

function headerEntries(source: HeaderSource): Array<[string, string]> {
  if (!source) return []
  if (Array.isArray(source)) return source as Array<[string, string]>
  const iterable = source as { entries?: () => Iterable<[string, string]> }
  if (typeof iterable.entries === 'function') return [...iterable.entries()]
  return Object.entries(source as Record<string, string>)
}

/**
 * Puts the command's headers on a request, and reports whether any of them were used.
 *
 * A header already on the request is replaced only if it still carries the value from `--header`
 * or `--header-file`. Anything else was set for this request by the SDK - the `Authorization` of a
 * completed OAuth sign-in, the Basic credentials of a token request - and is left alone.
 */
function applyCommandHeaders(
  init: RequestInit | undefined,
  commandHeaders: Record<string, string>,
  staticHeaders: Record<string, string>,
): { init: RequestInit; applied: boolean } {
  const merged = new Map<string, [string, string]>()
  for (const [name, value] of headerEntries(init?.headers)) merged.set(name.toLowerCase(), [name, value])

  const staticValues = new Map(Object.entries(staticHeaders).map(([name, value]) => [name.toLowerCase(), value]))

  let applied = false
  for (const [name, value] of Object.entries(commandHeaders)) {
    const key = name.toLowerCase()
    const existing = merged.get(key)
    if (existing === undefined || existing[1] === staticValues.get(key)) {
      merged.set(key, [name, value])
      applied = true
    }
  }

  return { init: { ...init, headers: Object.fromEntries(merged.values()) }, applied }
}

/** Whether a request body can be sent a second time. A stream is consumed by the first attempt. */
export function isReplayable(body: RequestInit['body'] | undefined): boolean {
  if (body === undefined || body === null) return true
  const stream = body as { getReader?: unknown; [Symbol.asyncIterator]?: unknown }
  return typeof stream.getReader !== 'function' && typeof stream[Symbol.asyncIterator] !== 'function'
}

/**
 * Wraps a fetch so requests to the MCP server carry the command's headers, and a 401 runs the
 * command again and retries the request once.
 *
 * Only the server's own origin gets the headers. The same fetch carries the SDK's OAuth discovery
 * and token requests, which can go to a separate authorization server, and the credential the
 * command printed is for the MCP server alone.
 */
export function withHeaderCommand(
  fetchFn: FetchLike,
  headerCommand: HeaderCommand,
  { serverUrl, staticHeaders, log = () => {} }: { serverUrl: string; staticHeaders: Record<string, string>; log?: Logger },
): FetchLike {
  const serverOrigin = new URL(serverUrl).origin

  return (async (url: string | URL, init?: RequestInit) => {
    if (new URL(url.toString()).origin !== serverOrigin) return fetchFn(url, init)

    const seen = headerCommand.generation()
    const first = applyCommandHeaders(init, headerCommand.headers(), staticHeaders)
    const response = await fetchFn(url, first.init)

    // A request the command's headers were not on cannot be fixed by running it again
    if (response.status !== 401 || !first.applied || !isReplayable(init?.body)) return response

    log('Remote server returned 401; running --header-command again')
    try {
      await headerCommand.refresh(seen)
    } catch (error) {
      log(`Could not refresh the headers: ${(error as Error).message}`)
      return response
    }

    await response.body?.cancel().catch(() => {})
    return fetchFn(url, applyCommandHeaders(init, headerCommand.headers(), staticHeaders).init)
  }) as FetchLike
}
