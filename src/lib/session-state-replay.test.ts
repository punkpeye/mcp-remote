import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { StreamableHTTPClientTransport, type Transport } from '@modelcontextprotocol/client'
import { mcpProxy } from './utils'

const serverUrl = 'https://mcp.example.test/mcp'

type Rpc = { jsonrpc: '2.0'; id?: number | string; method?: string; params?: any }
type Session = { uris: Set<string>; level?: string; push?: (message: object) => void; methods: string[] }

const encoder = new TextEncoder()
const updated = (uri: string) => ({ jsonrpc: '2.0', method: 'notifications/resources/updated', params: { uri } })

/** Lets everything already under way finish without moving the clock, then moves it. */
const elapse = async (ms = 0) => {
  for (let turn = 0; turn < 40; turn++) await vi.advanceTimersByTimeAsync(0)
  await vi.advanceTimersByTimeAsync(ms)
}

describe('Feature: Giving a new session what the client had set on the old one', () => {
  let transport: StreamableHTTPClientTransport
  let clientTransport: Transport
  let sendToClient: ReturnType<typeof vi.fn>
  /** What the server remembers, by session id. A restart forgets all of it. */
  let sessions: Map<string, Session>
  let opened: number
  /** Replaces the server's answer to a request, for the tests that need another one. */
  let intercept: (message: Rpc, sessionId: string) => Response | undefined | Promise<Response | undefined>

  const serverFetch = (async (input, init) => {
    const request = new Request(input, init)
    const sessionId = request.headers.get('mcp-session-id') ?? ''
    const session = sessions.get(sessionId)
    if (request.method === 'GET') {
      if (!session) return new Response(null, { status: 404 })
      const push = (controller: ReadableStreamDefaultController) => (message: object) =>
        controller.enqueue(encoder.encode(`data: ${JSON.stringify(message)}\n\n`))
      const body = new ReadableStream({ start: (controller) => void (session.push = push(controller)) })
      return new Response(body, { headers: { 'content-type': 'text/event-stream' } })
    }

    const message = (await request.json()) as Rpc
    const answer = (result: object, headers = {}) => Response.json({ jsonrpc: '2.0', id: message.id, result }, { headers })
    if (message.method === 'initialize') {
      sessions.set(`session-${++opened}`, { uris: new Set(), methods: [] })
      const result = { protocolVersion: '2025-11-25', capabilities: {}, serverInfo: { name: 'orders', version: '1.0.0' } }
      return answer(result, { 'mcp-session-id': `session-${opened}` })
    }
    if (!session) return new Response(null, { status: 404 })
    if (message.method) session.methods.push(message.method)
    const intercepted = await intercept(message, sessionId)
    if (intercepted) return intercepted
    if (message.id === undefined || message.method === undefined) return new Response(null, { status: 202 })

    if (message.method === 'resources/subscribe') session.uris.add(message.params.uri)
    if (message.method === 'resources/unsubscribe') session.uris.delete(message.params.uri)
    if (message.method === 'logging/setLevel') session.level = message.params.level
    // The one tool changes the orders
    if (message.method === 'tools/call')
      sessions.forEach(({ uris, push }) => uris.has('file:///orders') && push?.(updated('file:///orders')))
    return answer({})
  }) as typeof fetch

  const refuse = ({ id }: Rpc) => Response.json({ jsonrpc: '2.0', id, error: { code: -32002, message: 'Resource not found' } })

  let lastId = 0
  /** Sends a request the way a client does, and returns what it was answered with so far. */
  const ask = async (method: string, params: object = {}) => {
    const id = ++lastId
    clientTransport.onmessage!({ jsonrpc: '2.0', id, method, params } as never)
    await elapse()
    return () => sendToClient.mock.calls.map(([message]) => message).find((message) => message.id === id)
  }
  const updates = () => sendToClient.mock.calls.filter(([message]) => message.method === 'notifications/resources/updated')

  beforeEach(async () => {
    vi.useFakeTimers()
    vi.spyOn(console, 'error').mockImplementation(() => {})
    sessions = new Map()
    opened = 0
    intercept = () => undefined

    transport = new StreamableHTTPClientTransport(new URL(serverUrl), { fetch: serverFetch })
    await transport.start()
    sendToClient = vi.fn().mockResolvedValue(undefined)
    clientTransport = { send: sendToClient, start: vi.fn(), close: vi.fn().mockResolvedValue(undefined) } as unknown as Transport
    mcpProxy({ transportToClient: clientTransport, transportToServer: transport })
    await ask('initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'host', version: '1.0.0' } })
    clientTransport.onmessage!({ jsonrpc: '2.0', method: 'notifications/initialized' } as never)
    await elapse()
  })

  afterEach(async () => {
    await transport.close()
    vi.useRealTimers()
    vi.restoreAllMocks()
  })

  it('Scenario: subscriptions and the log level survive a restart of the server', async () => {
    // Given a client that subscribed to two resources, dropped one, was refused a third, and set the log level
    intercept = (message) => (message.params?.uri === 'file:///secret' ? refuse(message) : undefined)
    await ask('resources/subscribe', { uri: 'file:///orders' })
    await ask('resources/subscribe', { uri: 'file:///old' })
    await ask('resources/unsubscribe', { uri: 'file:///old' })
    await ask('resources/subscribe', { uri: 'file:///secret' })
    await ask('logging/setLevel', { level: 'debug' })

    // When the server restarts, and the client calls a tool that changes the resource
    sessions.clear()
    const answer = await ask('tools/call', { name: 'add_order' })

    // Then the new session had what the client still wanted, and only that, before the call reached it
    expect(sessions.get('session-2')).toMatchObject({ uris: new Set(['file:///orders']), level: 'debug' })
    expect(sessions.get('session-2')!.methods).toEqual([
      'notifications/initialized',
      'resources/subscribe',
      'logging/setLevel',
      'tools/call',
    ])

    // And the client got the update and its answer, and nothing it did not ask for
    expect(updates()).toHaveLength(1)
    expect(answer()).toHaveProperty('result')
    expect(sendToClient.mock.calls.filter(([message]) => String(message.id).startsWith('mcp-remote-'))).toEqual([])
  })

  it('Scenario: they survive every restart, also one in the middle of setting them again', async () => {
    await ask('resources/subscribe', { uri: 'file:///orders' })
    await ask('logging/setLevel', { level: 'debug' })

    for (const restart of [1, 2]) {
      // When the server restarts, and once more while the new session is being given its state
      sessions.clear()
      intercept = (message) => {
        if (message.method !== 'resources/subscribe') return undefined
        sessions.clear()
        return new Response(null, { status: 404 })
      }
      await ask('tools/list')

      // Then the next request still leaves the client with a session that has all of it
      intercept = () => undefined
      await ask('tools/list')
      expect(sessions.get(`session-${1 + restart * 2}`)).toMatchObject({ uris: new Set(['file:///orders']), level: 'debug' })
    }
  })

  it('Scenario: a resource the restarted server refuses does not cost the client the others', async () => {
    await ask('resources/subscribe', { uri: 'file:///removed' })
    await ask('resources/subscribe', { uri: 'file:///orders' })

    // When the server comes back without one of the resources
    sessions.clear()
    intercept = (message) => (message.params?.uri === 'file:///removed' ? refuse(message) : undefined)
    const answer = await ask('tools/list')

    // Then the other one is subscribed to, the request is answered, and the log names the one that is missing
    expect(sessions.get('session-2')!.uris).toEqual(new Set(['file:///orders']))
    expect(answer()).toHaveProperty('result')
    expect(console.error).toHaveBeenCalledWith(
      expect.stringMatching(/Could not repeat resources\/subscribe .*file:\/\/\/removed.*not found/),
    )
  })

  it('Scenario: two calls the old session refuses both wait until the new one has its state', async () => {
    // Given a server that takes a second to subscribe the new session
    await ask('resources/subscribe', { uri: 'file:///orders' })
    sessions.clear()
    intercept = async (message) => {
      if (message.method === 'resources/subscribe') await new Promise((resolve) => setTimeout(resolve, 1_000))
      return undefined
    }

    // When the client makes two calls at once that change the resource
    const answers = await Promise.all([ask('tools/call', { name: 'add_order' }), ask('tools/call', { name: 'add_order' })])
    await elapse(1_000)
    await elapse()

    // Then neither overtakes the subscription, so the client hears of both changes
    answers.forEach((answer) => expect(answer()).toHaveProperty('result'))
    expect(updates()).toHaveLength(2)
    expect(opened).toBe(2)
  })

  it('Scenario: a call the client cancels meanwhile is not sent again', async () => {
    // Given a call that waits for a server that takes a second to subscribe the new session
    await ask('resources/subscribe', { uri: 'file:///orders' })
    sessions.clear()
    intercept = async (message) => {
      if (message.method === 'resources/subscribe') await new Promise((resolve) => setTimeout(resolve, 1_000))
      return undefined
    }
    await ask('tools/call', { name: 'add_order' })

    // When the client cancels it before that is done
    clientTransport.onmessage!({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: lastId } } as never)
    await elapse(1_000)
    await elapse()

    // Then the new session does not run it
    expect(sessions.get('session-2')!.uris).toEqual(new Set(['file:///orders']))
    expect(sessions.get('session-2')!.methods).not.toContain('tools/call')
  })

  it('Scenario: an unsubscribe that arrives meanwhile has the last word', async () => {
    // Given a server that takes a second to subscribe the new session
    await ask('resources/subscribe', { uri: 'file:///orders' })
    sessions.clear()
    intercept = async (message) => {
      if (message.method === 'resources/subscribe') await new Promise((resolve) => setTimeout(resolve, 1_000))
      return undefined
    }
    await ask('tools/list')

    // When the client unsubscribes before that is done
    await ask('resources/unsubscribe', { uri: 'file:///orders' })
    await elapse(1_000)
    await elapse()

    // Then it is unsubscribed in the end
    expect(sessions.get('session-2')!.methods.slice(1)).toEqual(['resources/subscribe', 'tools/list', 'resources/unsubscribe'])
    expect(sessions.get('session-2')!.uris).toEqual(new Set())
  })

  it('Scenario: a server that does not answer holds the next request up for ten seconds at most', async () => {
    await ask('resources/subscribe', { uri: 'file:///orders' })
    sessions.clear()
    intercept = (message) => (message.method === 'resources/subscribe' ? new Promise<Response>(() => {}) : undefined)
    const answer = await ask('tools/list')

    await elapse(9_000)
    expect(answer()).toBeUndefined()
    await elapse(1_000)
    await elapse()
    expect(answer()).toHaveProperty('result')
  })

  it('Scenario: a server that has a question of its own first gets the answer', async () => {
    // Given a server that looks at the client's roots before it subscribes anybody
    let answered: (goOn?: undefined) => void = () => {}
    intercept = (message, sessionId) => {
      if (message.method === undefined) answered()
      if (message.method !== 'resources/subscribe' || sessionId === 'session-1') return undefined
      sessions.get(sessionId)!.push!({ jsonrpc: '2.0', id: 'roots', method: 'roots/list' })
      return new Promise((resolve) => (answered = resolve))
    }
    sendToClient.mockImplementation(async (message) => {
      if (message.method === 'roots/list') clientTransport.onmessage!({ jsonrpc: '2.0', id: message.id, result: { roots: [] } })
    })
    await ask('resources/subscribe', { uri: 'file:///orders' })

    // When it restarts
    sessions.clear()
    const answer = await ask('tools/list')

    // Then nothing had to time out
    expect(sessions.get('session-2')!.uris).toEqual(new Set(['file:///orders']))
    expect(answer()).toHaveProperty('result')
  })
})
