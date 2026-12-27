import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { StreamableHTTPClientTransport, type AuthProvider, type Transport } from '@modelcontextprotocol/client'
import { mcpProxy } from './utils'

const serverUrl = 'https://mcp.example.test/mcp'

type Rpc = { jsonrpc: '2.0'; id?: number | string; method?: string }

const encoder = new TextEncoder()

/** An event stream the test pushes messages down, and cuts when it chooses. */
const eventStream = () => {
  let controller!: ReadableStreamDefaultController<Uint8Array>
  const body = new ReadableStream<Uint8Array>({ start: (c) => void (controller = c) })
  return {
    response: new Response(body, { status: 200, headers: { 'content-type': 'text/event-stream' } }),
    push: (method: string) => controller.enqueue(encoder.encode(`event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', method })}\n\n`)),
    /** An event with an id and no data, which makes the stream one the client may resume. */
    prime: (eventId: string) => controller.enqueue(encoder.encode(`id: ${eventId}\ndata:\n\n`)),
    // What undici reports when the connection under a response body goes away
    cut: () => controller.error(new TypeError('terminated')),
  }
}

/** Lets everything already under way finish without moving the clock, then moves it. */
const elapse = async (ms = 0) => {
  for (let turn = 0; turn < 20; turn++) await vi.advanceTimersByTimeAsync(0)
  await vi.advanceTimersByTimeAsync(ms)
}

const refusal = (status: number) => () => new Response(null, { status })
const unreachable = () => {
  throw new TypeError('fetch failed')
}

describe('Feature: Reopening the stream the server pushes notifications down', () => {
  let transport: StreamableHTTPClientTransport
  let clientTransport: Transport
  let sendToClient: ReturnType<typeof vi.fn>
  /** Every stream the server opened, in order. */
  let streams: ReturnType<typeof eventStream>[]
  /** The `Last-Event-ID` of every GET the server was sent, in order. */
  let opens: (string | null)[]
  let sessions: number
  /** What the server does with a GET, and with a request other than `initialize`. */
  let answerGet: () => Response | Promise<Response>
  let answerRequest: (message: Rpc, sessionId: string | null) => Response

  const openStream = () => {
    const stream = eventStream()
    streams.push(stream)
    return stream.response
  }

  const serverFetch = (async (input, init) => {
    const request = new Request(input, init)
    if (request.method === 'GET') {
      opens.push(request.headers.get('last-event-id'))
      return answerGet()
    }
    const message = (await request.json()) as Rpc
    if (message.id === undefined) return new Response(null, { status: 202 })
    if (message.method !== 'initialize') return answerRequest(message, request.headers.get('mcp-session-id'))
    const result = { protocolVersion: '2025-11-25', capabilities: {}, serverInfo: { name: 'pushes', version: '1.0.0' } }
    return Response.json({ jsonrpc: '2.0', id: message.id, result }, { headers: { 'mcp-session-id': `session-${++sessions}` } })
  }) as typeof fetch

  const fromClient = (message: object) => clientTransport.onmessage!({ jsonrpc: '2.0', ...message } as never)
  const received = (method: string) => sendToClient.mock.calls.filter(([message]) => message.method === method)

  /** Connects a client through the proxy, with the transport's own reconnection settings, and finishes the handshake. */
  const connect = async ({
    authProvider,
    ...options
  }: { authProvider?: AuthProvider } & Pick<Parameters<typeof mcpProxy>[0], 'keepAlive' | 'protocolMode'> = {}) => {
    transport = new StreamableHTTPClientTransport(new URL(serverUrl), { fetch: serverFetch, authProvider })
    await transport.start()
    sendToClient = vi.fn().mockResolvedValue(undefined)
    clientTransport = {
      send: sendToClient,
      start: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
    } as unknown as Transport
    mcpProxy({ transportToClient: clientTransport, transportToServer: transport, ...options })

    const clientInfo = { name: 'host', version: '1.0.0' }
    fromClient({ id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo } })
    await elapse()
    fromClient({ method: 'notifications/initialized' })
    await elapse()
  }

  beforeEach(() => {
    vi.useFakeTimers()
    vi.spyOn(console, 'error').mockImplementation(() => {})
    streams = []
    opens = []
    sessions = 0
    answerGet = openStream
    answerRequest = (message) => Response.json({ jsonrpc: '2.0', id: message.id, result: {} })
  })

  afterEach(async () => {
    await transport.close()
    vi.useRealTimers()
    vi.restoreAllMocks()
  })

  it.each([
    ['cannot be reached', unreachable],
    ['is being restarted behind a proxy', refusal(502)],
    ['has not noticed that the old stream is gone', refusal(409)],
    ['is turning away clients that all reconnect at once', refusal(429)],
  ])('Scenario: the stream comes back after the server %s for ten minutes', async (_, answer) => {
    // Given a client whose event stream drops, and a server that will not open another for a while
    await connect()
    answerGet = answer
    streams[0].cut()
    await elapse(10 * 60_000)

    // When the server opens streams again
    answerGet = openStream
    await elapse(30_000)

    // Then there is one new stream, and what the server pushes down it reaches the client
    expect(streams).toHaveLength(2)
    streams[1].push('notifications/tools/list_changed')
    await elapse()
    expect(received('notifications/tools/list_changed')).toHaveLength(1)
  })

  it('Scenario: the stream comes back every time it is lost', async () => {
    await connect()

    for (const lost of [1, 2, 3]) {
      // When the stream drops again, for longer than the transport keeps trying
      answerGet = unreachable
      streams.at(-1)!.cut()
      await elapse(60_000)
      answerGet = openStream
      await elapse(30_000)

      // Then it is replaced again
      expect(streams).toHaveLength(lost + 1)
    }
  })

  it('Scenario: the stream comes back when a request is lost in the same moment', async () => {
    // Given a request answered on a stream the client may resume
    await connect()
    const answer = eventStream()
    answerRequest = () => answer.response
    fromClient({ id: 2, method: 'tools/call', params: { name: 'slow' } })
    await elapse()
    answer.prime('event-1')
    await elapse()

    // When the network takes both streams, and every attempt to get them back fails for both at once
    const attempts: ((error: Error) => void)[] = []
    answerGet = () => new Promise((_, reject) => attempts.push(reject))
    streams[0].cut()
    answer.cut()
    for (const wait of [1_000, 1_500]) {
      await elapse(wait)
      expect(attempts).toHaveLength(2)
      for (const fail of attempts.splice(0)) fail(new TypeError('fetch failed'))
    }
    await elapse()
    expect(sendToClient).toHaveBeenCalledWith(expect.objectContaining({ id: 2, error: expect.objectContaining({ code: -32001 }) }))

    // Then the event stream still comes back
    answerGet = openStream
    await elapse(30_000)
    expect(streams).toHaveLength(2)
  })

  it('Scenario: a session the server has ended is left for the next request to replace', async () => {
    // Given a server that restarted, and so knows nothing of the session
    await connect()
    answerGet = refusal(404)
    streams[0].cut()
    await elapse(10_000)

    // Then the proxy stops asking for a stream on it
    const asked = opens.length
    await elapse(10 * 60_000)
    expect(opens).toHaveLength(asked)
    expect(sessions).toBe(1)

    // When the client sends its next request
    answerGet = openStream
    answerRequest = (message, sessionId) =>
      sessionId === 'session-1' ? new Response(null, { status: 404 }) : Response.json({ jsonrpc: '2.0', id: message.id, result: {} })
    fromClient({ id: 2, method: 'tools/list' })
    await elapse(10 * 60_000)

    // Then the new session has a stream, and only one
    expect(sessions).toBe(2)
    expect(streams).toHaveLength(2)
  })

  it('Scenario: a session replaced while the stream is down gets one stream', async () => {
    // Given a stream the proxy is still trying to reopen
    await connect()
    answerGet = unreachable
    streams[0].cut()
    await elapse(10_000)

    // When a request finds the session gone, and a new one is set up
    answerGet = openStream
    answerRequest = (message, sessionId) =>
      sessionId === 'session-1' ? new Response(null, { status: 404 }) : Response.json({ jsonrpc: '2.0', id: message.id, result: {} })
    fromClient({ id: 2, method: 'tools/list' })
    await elapse(10 * 60_000)

    // Then the stream that came with it is the only new one
    expect(sessions).toBe(2)
    expect(streams).toHaveLength(2)
  })

  it('Scenario: a server that wants a sign-in is not asked again', async () => {
    // Given a server that stops accepting the token, and a sign-in nobody completes
    const signIns = vi.fn().mockResolvedValue(undefined)
    await connect({ authProvider: { token: async () => 'token', onUnauthorized: signIns } })
    answerGet = unreachable
    streams[0].cut()
    await elapse(3_000)
    answerGet = refusal(401)
    await elapse(10 * 60_000)

    // Then it is asked once, so a sign-in page is not opened on a timer
    expect(signIns).toHaveBeenCalledTimes(1)
  })

  it("Scenario: losing a request's own stream does not open a second event stream", async () => {
    // Given a request answered on a stream the client may resume, which drops and cannot be resumed
    await connect()
    const answer = eventStream()
    answerRequest = () => answer.response
    answerGet = refusal(400)
    fromClient({ id: 2, method: 'tools/call', params: { name: 'slow' } })
    await elapse()
    answer.prime('event-1')
    await elapse()
    answer.cut()

    // Then the request fails as soon as the transport gives up on it
    await elapse(2_500)
    expect(sendToClient).toHaveBeenCalledWith(expect.objectContaining({ id: 2, error: expect.objectContaining({ code: -32001 }) }))

    // And the event stream, which never dropped, is left alone
    answerGet = openStream
    await elapse(10 * 60_000)
    expect(opens).toEqual([null, 'event-1', 'event-1'])
  })

  it("Scenario: losing a keep-alive ping's own stream does not open a second event stream", async () => {
    // Given a ping answered on a stream the client may resume, which drops and cannot be resumed
    await connect({ keepAlive: { enabled: true, intervalMs: 60_000 } })
    const answer = eventStream()
    answerRequest = () => answer.response
    answerGet = refusal(400)
    await elapse(60_000)
    answer.prime('event-1')
    await elapse()
    answer.cut()

    // When the transport has given up on it, and later pings are answered as usual
    answerRequest = (message) => Response.json({ jsonrpc: '2.0', id: message.id, result: {} })
    await elapse(3_000)
    answerGet = openStream
    await elapse(10 * 60_000)

    // Then the event stream, which never dropped, is left alone
    expect(opens).toEqual([null, 'event-1', 'event-1'])
  })

  it('Scenario: losing the stream of a subscription being repeated on a new session does not open a second event stream', async () => {
    // Given a client with a subscription, and a server that has ended the session
    await connect()
    fromClient({ id: 2, method: 'resources/subscribe', params: { uri: 'file:///orders' } })
    await elapse()
    const answer = eventStream()
    answerRequest = (message, sessionId) => {
      if (sessionId === 'session-1') return new Response(null, { status: 404 })
      return message.method === 'resources/subscribe' ? answer.response : Response.json({ jsonrpc: '2.0', id: message.id, result: {} })
    }
    fromClient({ id: 3, method: 'tools/list' })
    await elapse()

    // When the repeated subscription is answered on a stream the client may resume, which drops and cannot be resumed
    answer.prime('event-1')
    await elapse()
    answerGet = refusal(400)
    answer.cut()
    await elapse(3_000)
    answerGet = openStream
    await elapse(10 * 60_000)

    // Then the event stream of the new session, which never dropped, is left alone
    expect(opens).toEqual([null, null, 'event-1', 'event-1'])
  })

  it('Scenario: a 2026-07-28 server is not asked for a stream that era does not have', async () => {
    // Given a server whose notifications arrive on a subscription, answered on a stream the client may resume
    const subscription = eventStream()
    answerRequest = (message) => {
      if (message.method === 'subscriptions/listen') return subscription.response
      const result = { supportedVersions: ['2026-07-28'], capabilities: { tools: { listChanged: true } } }
      return Response.json({ jsonrpc: '2.0', id: message.id, result })
    }
    await connect({ protocolMode: 'auto' })
    subscription.prime('event-1')
    await elapse()

    // When it drops and cannot be resumed
    answerGet = refusal(400)
    subscription.cut()
    await elapse(3_000)
    answerGet = openStream
    await elapse(10 * 60_000)

    // Then the only thing asked for was the rest of that stream
    expect(opens).toEqual(['event-1', 'event-1'])
  })

  it('Scenario: nothing is reopened once the client has gone', async () => {
    // Given a stream the proxy is still trying to reopen
    await connect()
    answerGet = unreachable
    streams[0].cut()
    await elapse(10_000)

    // When the client goes away
    const asked = opens.length
    clientTransport.onclose!()
    await elapse(10 * 60_000)

    // Then the server hears nothing more
    expect(opens).toHaveLength(asked)
  })
})
