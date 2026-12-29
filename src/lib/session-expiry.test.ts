import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { StreamableHTTPClientTransport, type Transport } from '@modelcontextprotocol/client'
import { mcpProxy } from './utils'

const serverUrl = 'https://mcp.example.test/mcp'

type Rpc = { jsonrpc: '2.0'; id?: number | string; method?: string; result?: unknown }

const protocolVersion = '2025-11-25'
const HANDSHAKE_MS = 100
/** A method the server refuses on any session, with `refusalOfUnknown`. */
const UNKNOWN = 'tools/unknown'

const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

/** Moves the clock in small steps, so that what one answer sets off is under way before the next one arrives. */
const elapse = async (ms: number) => {
  for (let passed = 0; passed < ms; passed += 5) await vi.advanceTimersByTimeAsync(5)
}

describe('Feature: Replacing a session the server has dropped', () => {
  let transport: StreamableHTTPClientTransport
  let clientTransport: Transport
  let sendToClient: ReturnType<typeof vi.fn>
  /** How many sessions the server has opened, and the only one it knows. */
  let sessions: number
  let current: string | null
  /** What has reached each session: the methods of requests, and the ids of answers to its own. */
  let reached: string[]
  /** The ids of everything the server has been sent, also of what it has refused. */
  let sent: Rpc['id'][]
  /** How the server turns handshakes away, if it does, and requests that name no session. */
  let refuseHandshake: (() => Response) | undefined
  let refusalWithoutId: number
  let refusalOfUnknown: number
  /** How long the server takes over a request, by its id. */
  let latency: Record<number, number>

  const serverFetch = (async (input, init) => {
    const request = new Request(input, init)
    const sessionId = request.headers.get('mcp-session-id')
    if (request.method === 'DELETE') await wait(200)
    if (request.method !== 'POST') return new Response(null, { status: 405 })
    const message = (await request.json()) as Rpc
    sent.push(message.id)

    if (message.method === 'initialize') {
      if (sessionId !== null) return new Response(null, { status: 400 })
      await wait(HANDSHAKE_MS)
      if (refuseHandshake) return refuseHandshake()
      current = `session-${++sessions}`
      const result = { protocolVersion, capabilities: {}, serverInfo: { name: 'sessions', version: '1.0.0' } }
      return Response.json({ jsonrpc: '2.0', id: message.id, result }, { headers: { 'mcp-session-id': current } })
    }

    // The spec has a server refuse a session it does not know with a 404
    const refusal = sessionId === null ? refusalWithoutId : sessionId === current ? undefined : 404
    await wait(latency[message.id as number] ?? 10)
    if (refusal) return new Response(`refused with ${refusal}`, { status: refusal })
    if (message.id === undefined) return new Response(null, { status: 202 })
    reached.push(`${sessionId}: ${message.method ?? message.id}`)
    if (message.method === UNKNOWN) return new Response(null, { status: refusalOfUnknown })
    if (message.method === undefined) return new Response(null, { status: 202 })
    return Response.json({ jsonrpc: '2.0', id: message.id, result: {} })
  }) as typeof fetch

  const fromClient = (message: object) => clientTransport.onmessage!({ jsonrpc: '2.0', ...message } as never)
  const fromServer = (message: object) => transport.onmessage!({ jsonrpc: '2.0', ...message } as never)
  const answersTo = (id: number) => sendToClient.mock.calls.map(([message]) => message).filter((message) => message.id === id)
  const initialize = async (id: number) => {
    const clientInfo = { name: 'host', version: '1.0.0' }
    fromClient({ id, method: 'initialize', params: { protocolVersion, capabilities: {}, clientInfo } })
    await elapse(HANDSHAKE_MS + 50)
    if (!answersTo(id)[0]?.result) return
    fromClient({ method: 'notifications/initialized' })
    await elapse(50)
  }
  const answered = [expect.objectContaining({ result: {} })]
  const failed = [expect.objectContaining({ error: expect.objectContaining({ code: -32001 }) })]

  beforeEach(async () => {
    vi.useFakeTimers()
    vi.spyOn(console, 'error').mockImplementation(() => {})
    sessions = 0
    refuseHandshake = undefined
    refusalWithoutId = 400
    refusalOfUnknown = 400
    latency = {}
    reached = []
    sent = []

    transport = new StreamableHTTPClientTransport(new URL(serverUrl), { fetch: serverFetch })
    await transport.start()
    sendToClient = vi.fn().mockResolvedValue(undefined)
    clientTransport = {
      send: sendToClient,
      start: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
    } as unknown as Transport
    mcpProxy({ transportToClient: clientTransport, transportToServer: transport })

    await initialize(1)

    // Given a client whose session the server no longer knows
    current = null
  })

  afterEach(async () => {
    await transport.close()
    vi.useRealTimers()
    vi.restoreAllMocks()
  })

  it.each([
    ['for naming the old session', 0, 50, 404],
    ['for naming none, while the new one is being opened', 30, 10, 400],
    ['for naming none, just before the handshake is over', 30, 85, 400],
    ['for naming none, with a 404', 30, 10, 404],
    ['for naming the old session, after the new one has been opened', 0, 300, 404],
    ['for naming none, after the new one has been opened', 30, 300, 400],
  ])('Scenario: a second request is refused %s', async (_, sentAfter, refusedAfter, status) => {
    refusalWithoutId = status
    latency = { 3: refusedAfter }
    fromClient({ id: 2, method: 'tools/list' })
    await elapse(sentAfter)
    fromClient({ id: 3, method: 'tools/list' })
    await elapse(1000)

    // Then both are answered, on the same new session
    expect(answersTo(2)).toEqual(answered)
    expect(answersTo(3)).toEqual(answered)
    expect(sessions).toBe(2)
  })

  it('Scenario: a second request is refused with a 500, while the new session is being opened', async () => {
    refusalWithoutId = 500
    fromClient({ id: 2, method: 'tools/list' })
    await elapse(30)
    fromClient({ id: 3, method: 'tools/list' })
    await elapse(1000)

    // Then it is not sent again
    expect(answersTo(3)).toEqual(failed)
    expect(sent.filter((id) => id === 3)).toHaveLength(1)
  })

  it('Scenario: the server drops the new session as well, before the handshake is over', async () => {
    fromClient({ id: 2, method: 'tools/list' })
    await elapse(HANDSHAKE_MS + 15)
    latency = { 3: 50 }
    fromClient({ id: 3, method: 'tools/list' })
    current = null
    await elapse(1000)

    // Then a request that named it is answered on one more session
    expect(answersTo(3)).toEqual(answered)
    expect(sessions).toBe(3)
  })

  it('Scenario: no new session can be opened', async () => {
    refuseHandshake = () => new Response('starting', { status: 503 })
    latency = { 3: 50 }
    fromClient({ id: 2, method: 'tools/list' })
    fromClient({ id: 3, method: 'tools/list' })
    await elapse(500)

    // Then both fail with an error of their own
    const failedWith = (reason: string) => [
      expect.objectContaining({ error: expect.objectContaining({ message: expect.stringContaining(reason) }) }),
    ]
    expect(answersTo(2)).toEqual(failedWith('starting'))
    expect(answersTo(3)).toEqual(failedWith('refused with 404'))

    // And the client can still open one by itself
    refuseHandshake = undefined
    await initialize(4)
    fromClient({ id: 5, method: 'tools/list' })
    await elapse(500)
    expect(answersTo(5)).toEqual(answered)
    expect(sessions).toBe(2)
  })

  it('Scenario: the host leaves while two requests wait for the new session', async () => {
    latency = { 3: 50 }
    fromClient({ id: 2, method: 'tools/call' })
    fromClient({ id: 3, method: 'tools/call' })
    await elapse(HANDSHAKE_MS + 15)
    clientTransport.onclose!()
    await elapse(500)

    // Then the server does not run them for nobody
    expect(reached).toEqual([])
  })

  it.each([400, 404])('Scenario: the new session refuses a request with a %i of its own', async (status) => {
    refusalOfUnknown = status
    fromClient({ id: 2, method: 'tools/list' })
    fromClient({ id: 3, method: UNKNOWN })
    await elapse(1000)

    // Then it is not sent a third time, and the session stays
    expect(answersTo(3)).toEqual(failed)
    expect(reached).toEqual(['session-2: tools/list', 'session-2: tools/unknown'])
    expect(sessions).toBe(2)
  })

  it.each([
    ['while the new one is being opened', 50],
    ['after the new one has been opened', 300],
  ])('Scenario: the old session refuses an answer of the client %s', async (_, refusedAfter) => {
    latency = { 0: refusedAfter }
    fromClient({ id: 2, method: 'tools/list' })
    fromClient({ id: 0, result: { action: 'accept' } })
    await elapse(1000)

    // Then the new one does not get it, where it could pass for an answer to a question of its own
    expect(reached).toEqual(['session-2: tools/list'])
    expect(sessions).toBe(2)
  })

  it.each([
    ['before the server refuses them', 35],
    ['while they wait for the new session', 10],
  ])('Scenario: the client cancels two requests %s', async (_, refusedAfter) => {
    latency = { 2: refusedAfter, 3: refusedAfter }
    fromClient({ id: 2, method: 'tools/call' })
    fromClient({ id: 3, method: 'tools/call' })
    await elapse(30)
    fromClient({ method: 'notifications/cancelled', params: { requestId: 2 } })
    fromClient({ method: 'notifications/cancelled', params: { requestId: 3 } })
    await elapse(500)
    fromClient({ id: 4, method: 'tools/list' })
    await elapse(500)

    // Then the server runs only what the client sends next
    expect(reached).toEqual(['session-2: tools/list'])
    expect(answersTo(4)).toEqual(answered)
  })

  it('Scenario: the client cancels a request right after sending it', async () => {
    // Given both messages in one read, the cancellation arrives before the request is sent
    latency = { 2: 50 }
    fromClient({ id: 2, method: 'tools/call' })
    fromClient({ method: 'notifications/cancelled', params: { requestId: 2 } })
    await elapse(500)

    // Then the new session does not run it
    expect(reached).toEqual([])
    expect(answersTo(2)).toEqual([])
  })

  it('Scenario: the server asks something under the id of a request it then refuses', async () => {
    latency = { 2: 50 }
    fromClient({ id: 2, method: 'tools/list' })
    await elapse(20)
    fromServer({ id: 2, method: 'ping' })
    await elapse(500)

    // Then the client still gets its answer
    expect(answersTo(2).filter((message) => message.method === undefined)).toEqual(answered)
  })

  it('Scenario: the client cancels a request that waits for a session the server will not open', async () => {
    refuseHandshake = () => new Response('starting', { status: 503 })
    fromClient({ id: 2, method: 'tools/list' })
    fromClient({ id: 3, method: 'tools/call' })
    await elapse(30)
    fromClient({ method: 'notifications/cancelled', params: { requestId: 3 } })
    await elapse(500)

    // Then the client hears only about the other one
    expect(answersTo(2)).toEqual(failed)
    expect(answersTo(3)).toEqual([])
  })
})
