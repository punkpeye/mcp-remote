import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { StreamableHTTPClientTransport, type Transport } from '@modelcontextprotocol/client'
import { closeRemoteTransport, mcpProxy } from './utils'

const serverUrl = 'https://mcp.example.test/mcp'

type Rpc = { jsonrpc: '2.0'; id?: number | string; method?: string }

/** A DELETE the server received: for which session, whether it was answered, and whether the client gave up on it first. */
type Deletion = { sessionId: string | null; answered: boolean; abandoned: boolean }

type ServerOptions = {
  /** The session id `initialize` hands out, or null for a server that keeps no sessions. */
  sessionId?: string | null
  /** Decides when, and whether, a DELETE is answered. Handed the request's signal. */
  answerDelete?: (signal?: AbortSignal | null) => Promise<Response>
  /** Answers a request other than `initialize` in its own way, or leaves it to the default when it returns nothing. */
  answerRequest?: (message: Rpc) => Promise<Response | undefined>
}

/** A streamable HTTP server that opens a session on `initialize`, as most do, and records every handshake and DELETE. */
const sessionServer = ({
  sessionId = 'session-1',
  answerDelete = async () => new Response(null, { status: 200 }),
  answerRequest = async () => undefined,
}: ServerOptions = {}) => {
  const deletions: Deletion[] = []
  const handshakes: Rpc[] = []
  const serverFetch = (async (input, init) => {
    const request = new Request(input, init)
    if (request.method === 'DELETE') {
      const deletion: Deletion = { sessionId: request.headers.get('mcp-session-id'), answered: false, abandoned: false }
      deletions.push(deletion)
      init?.signal?.addEventListener('abort', () => {
        if (!deletion.answered) deletion.abandoned = true
      })
      const response = await answerDelete(init?.signal)
      deletion.answered = true
      return response
    }
    if (request.method !== 'POST') return new Response(null, { status: 405 })
    const message = (await request.json()) as Rpc
    if (message.id === undefined) return new Response(null, { status: 202 })
    if (message.method === 'initialize') {
      handshakes.push(message)
    } else {
      const answer = await answerRequest(message)
      if (answer) return answer
    }
    const result =
      message.method === 'initialize'
        ? { protocolVersion: '2025-11-25', capabilities: {}, serverInfo: { name: 'sessions', version: '1.0.0' } }
        : {}
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: message.id, result }), {
      status: 200,
      headers: { 'content-type': 'application/json', ...(sessionId ? { 'mcp-session-id': sessionId } : {}) },
    })
  }) as typeof fetch
  return { fetch: serverFetch, deletions, handshakes }
}

/** A DELETE the server never answers; it only ends when the client abandons it. */
const neverAnswered = (signal?: AbortSignal | null) =>
  new Promise<Response>((_resolve, reject) => {
    signal?.addEventListener('abort', () => reject(new DOMException('This operation was aborted', 'AbortError')))
  })

describe('Feature: Ending the remote session when the client goes away', () => {
  let transport: StreamableHTTPClientTransport
  let clientTransport: Transport
  let sendToClient: ReturnType<typeof vi.fn>

  /** Starts the proxy against `server` and completes the client's handshake through it. */
  const connect = async (server: ReturnType<typeof sessionServer>) => {
    transport = new StreamableHTTPClientTransport(new URL(serverUrl), { fetch: server.fetch })
    // As `connectToRemoteServer` does before handing the transport over
    await transport.start()
    sendToClient = vi.fn().mockResolvedValue(undefined)
    clientTransport = {
      send: sendToClient,
      start: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
    } as unknown as Transport
    mcpProxy({ transportToClient: clientTransport, transportToServer: transport })

    clientTransport.onmessage!({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'host', version: '1.0.0' } },
    } as never)
    await vi.waitFor(() => expect(sendToClient).toHaveBeenCalledWith(expect.objectContaining({ id: 1, result: expect.anything() })))
  }

  /** What the local stdio transport does when the host closes stdin. */
  const hostGoesAway = () => clientTransport.onclose!()

  beforeEach(() => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
  })

  afterEach(async () => {
    vi.useRealTimers()
    await transport?.close()
    vi.restoreAllMocks()
  })

  it('Scenario: the client going away ends its session on the server', async () => {
    // Given a proxy whose client has a session open on the server
    const server = sessionServer()
    await connect(server)
    expect(transport.sessionId).toBe('session-1')

    // When the host goes away
    hostGoesAway()

    // Then the server is told the session is over, and the DELETE is allowed to finish
    await vi.waitFor(() => expect(server.deletions).toEqual([{ sessionId: 'session-1', answered: true, abandoned: false }]))
  })

  it('Scenario: the shutdown that follows waits for that DELETE instead of aborting it', async () => {
    // Given a server that takes a moment to answer a DELETE
    const server = sessionServer({
      answerDelete: async () => {
        await new Promise((resolve) => setTimeout(resolve, 50))
        return new Response(null, { status: 200 })
      },
    })
    await connect(server)

    // When the host goes away, and the process's own shutdown closes the remote transport straight after
    hostGoesAway()
    await closeRemoteTransport(transport)

    // Then by the time the shutdown is done the one DELETE has been answered, not cut off
    expect(server.deletions).toEqual([{ sessionId: 'session-1', answered: true, abandoned: false }])
  })

  it('Scenario: a server that never answers the DELETE does not hold up the exit', async () => {
    // Given a server that never answers a DELETE
    const server = sessionServer({ answerDelete: neverAnswered })
    await connect(server)

    // When the process shuts down
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    let closed = false
    const closing = closeRemoteTransport(transport).then(() => (closed = true))
    await vi.advanceTimersByTimeAsync(1_000)
    expect(closed).toBe(false)
    await vi.advanceTimersByTimeAsync(500)
    await closing

    // Then it gives up on the DELETE after a bounded wait and closes the transport anyway
    expect(closed).toBe(true)
    expect(server.deletions).toEqual([{ sessionId: 'session-1', answered: false, abandoned: true }])
  })

  it('Scenario: a request refused because the session has just ended does not open another', async () => {
    // Given a client request still open on the server when the host goes away, which the server
    // refuses with a 404 once the session is deleted - before the DELETE itself is answered
    let refuse!: () => void
    const deleted = new Promise<void>((resolve) => (refuse = resolve))
    const server = sessionServer({
      answerDelete: async () => {
        refuse()
        await new Promise((resolve) => setTimeout(resolve, 20))
        return new Response(null, { status: 200 })
      },
      answerRequest: async () => {
        await deleted
        return new Response(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32001, message: 'Session not found' } }), {
          status: 404,
          headers: { 'content-type': 'application/json' },
        })
      },
    })
    await connect(server)
    clientTransport.onmessage!({ jsonrpc: '2.0', id: 2, method: 'tools/list' } as never)

    // When the host goes away and the process shuts down
    hostGoesAway()
    await closeRemoteTransport(transport)

    // Then the proxy does not take the 404 for an expired session and open a new one nobody would end
    expect(server.handshakes).toHaveLength(1)
    expect(server.deletions).toEqual([{ sessionId: 'session-1', answered: true, abandoned: false }])
  })

  it('Scenario: a server that keeps no sessions is sent no DELETE', async () => {
    // Given a server that never hands out a session id
    const server = sessionServer({ sessionId: null })
    await connect(server)

    // When the host goes away and the process shuts down
    hostGoesAway()
    await closeRemoteTransport(transport)

    // Then there was no session to end
    expect(server.deletions).toEqual([])
  })
})
