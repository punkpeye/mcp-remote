import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { StreamableHTTPClientTransport, type Transport } from '@modelcontextprotocol/client'
import { paramHeadersFor, readParamHeaders } from './param-headers'
import { encodeMcpHeaderValue, mcpProxy } from './utils'

const region = { type: 'string', 'x-mcp-header': 'Region' }
const objectOf = (properties: object) => ({ type: 'object', properties })

describe('Feature: Reading which arguments a tool wants mirrored', () => {
  it('Scenario: Annotated arguments are found at any depth of nested objects', () => {
    const schema = objectOf({
      region,
      query: { type: 'string' },
      target: objectOf({ dryRun: { type: 'boolean', 'x-mcp-header': 'Dry-Run' } }),
    })

    expect(readParamHeaders(schema)).toEqual({
      headers: [
        { name: 'Region', path: ['region'] },
        { name: 'Dry-Run', path: ['target', 'dryRun'] },
      ],
    })
  })

  it.each([
    ['a tool without a schema', undefined],
    ['a schema without annotations', objectOf({ query: { type: 'string' } })],
    ['a parameter that is itself called x-mcp-header', objectOf({ 'x-mcp-header': { type: 'string' } })],
    ['an example value that has a key of that name', objectOf({ query: { type: 'object', examples: [{ 'x-mcp-header': 'Region' }] } })],
  ])('Scenario: Nothing is mirrored for %s', (_, schema) => {
    expect(readParamHeaders(schema)).toEqual({ headers: [] })
  })

  it('Scenario: A parameter that may also be null can be mirrored', () => {
    expect(readParamHeaders(objectOf({ region: { ...region, type: ['string', 'null'] } }))).toHaveProperty('headers.length', 1)
  })

  it.each([
    ['an empty name', objectOf({ region: { ...region, 'x-mcp-header': '' } })],
    ['a name that would split the header', objectOf({ region: { ...region, 'x-mcp-header': 'Region\r\nX-Evil' } })],
    ['a name that is not a string', objectOf({ region: { ...region, 'x-mcp-header': 1 } })],
    ['one name twice, in different case', objectOf({ region, zone: { type: 'string', 'x-mcp-header': 'REGION' } })],
    ['a number parameter', objectOf({ ratio: { type: 'number', 'x-mcp-header': 'Ratio' } })],
    ['an object parameter', objectOf({ region: { type: 'object', 'x-mcp-header': 'Region' } })],
    ['a parameter without a type', objectOf({ region: { 'x-mcp-header': 'Region' } })],
    ['the schema itself', { ...objectOf({}), 'x-mcp-header': 'Region' }],
    ['the items of an array', objectOf({ regions: { type: 'array', items: region } })],
    ['a branch of oneOf', { type: 'object', oneOf: [objectOf({ region })] }],
    ['a definition reached through $ref', { ...objectOf({ region: { $ref: '#/$defs/region' } }), $defs: { region } }],
  ])('Scenario: The tool is invalid with an annotation on %s', (_, schema) => {
    expect(readParamHeaders(schema)).toHaveProperty('invalid')
  })
})

describe('Feature: Mirroring the arguments of a call', () => {
  const headersFor = (value: unknown) => paramHeadersFor([{ name: 'V', path: ['v'] }], { v: value }, encodeMcpHeaderValue)

  it.each([
    ['us-west1', 'us-west1'],
    [42, '42'],
    [-7, '-7'],
    [false, 'false'],
    ['Hello, 世界', '=?base64?SGVsbG8sIOS4lueVjA==?='],
    ['line1\nline2', '=?base64?bGluZTEKbGluZTI=?='],
    ['', '=?base64??='],
  ])('Scenario: %j is sent as %s', (value, header) => {
    expect(headersFor(value)).toEqual({ 'Mcp-Param-V': header })
  })

  it.each([[null], [undefined], [{}], [['a']], [2 ** 53]])('Scenario: %j has no header', (value) => {
    expect(headersFor(value)).toEqual({})
  })

  it('Scenario: An argument is read only where the caller put it', () => {
    const headers = [
      { name: 'Name', path: ['constructor', 'name'] },
      { name: 'Zone', path: ['target', 'zone'] },
    ]

    expect(paramHeadersFor(headers, { zone: 'a' }, encodeMcpHeaderValue)).toEqual({})
    expect(paramHeadersFor(headers, undefined, encodeMcpHeaderValue)).toEqual({})
  })
})

describe('Feature: Calling a tool that wants arguments mirrored through the proxy', () => {
  const VERSION = '2026-07-28'
  const sql = (annotation = 'Region') => ({
    name: 'execute_sql',
    inputSchema: objectOf({ region: { type: 'string', 'x-mcp-header': annotation } }),
  })
  const call = { id: 'call', method: 'tools/call', params: { name: 'execute_sql', arguments: { region: 'us-west1' } } }

  let transport: StreamableHTTPClientTransport
  let clientTransport: Transport
  let sendToClient: ReturnType<typeof vi.fn>
  /** Every request the server was sent, in order. */
  let requests: { message: any; headers: Headers }[]
  /** The pages of the server's tool list. */
  let pages: object[][]
  /** The header the server checks against `arguments.region`. */
  let checkedHeader: string
  let answerCall: (message: any) => object
  let refuse: (body: object) => Response
  let beforeList: () => Promise<void>

  /** A 2026-07-28 server, which refuses a call whose header and body disagree. */
  const serverFetch = (async (input, init) => {
    const request = new Request(input, init)
    const message = (await request.json()) as any
    requests.push({ message, headers: request.headers })
    const answer = (body: object) => Response.json({ jsonrpc: '2.0', id: message.id, ...body })

    if (message.method === 'server/discover') return answer({ result: { supportedVersions: [VERSION], capabilities: { tools: {} } } })
    if (message.method === 'tools/list') {
      await beforeList()
      const page = Number(message.params.cursor ?? 0)
      const nextCursor = page + 1 < pages.length ? String(page + 1) : undefined
      return answer({ result: { resultType: 'complete', tools: pages[page], nextCursor } })
    }
    if (request.headers.get(checkedHeader) !== message.params.arguments.region) {
      return refuse({ jsonrpc: '2.0', id: message.id, error: { code: -32020, message: `${checkedHeader} does not match the body` } })
    }
    return answer({ result: answerCall(message) })
  }) as typeof fetch

  const fromClient = (message: object) => clientTransport.onmessage!({ jsonrpc: '2.0', ...message } as never)
  const answerTo = (id: string) =>
    vi.waitUntil(() => sendToClient.mock.calls.map(([message]) => message).find((message) => message.id === id))
  const sent = (method: string) => requests.filter(({ message }) => message.method === method)

  const connect = async (options: Partial<Parameters<typeof mcpProxy>[0]> = {}) => {
    transport = new StreamableHTTPClientTransport(new URL('https://mcp.example.test/mcp'), { fetch: serverFetch })
    await transport.start()
    sendToClient = vi.fn().mockResolvedValue(undefined)
    clientTransport = {
      send: sendToClient,
      start: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
    } as unknown as Transport
    mcpProxy({ transportToClient: clientTransport, transportToServer: transport, ...options })
  }

  /** Connects a 2025-era client, whose handshake the proxy answers. */
  const connectBridged = async () => {
    await connect({ protocolMode: 'auto' })
    const params = { protocolVersion: '2025-11-25', capabilities: { sampling: {} }, clientInfo: { name: 'host', version: '1.0.0' } }
    fromClient({ id: 'init', method: 'initialize', params })
    await answerTo('init')
  }

  beforeEach(() => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    requests = []
    pages = [[sql()]]
    checkedHeader = 'Mcp-Param-Region'
    answerCall = () => ({ resultType: 'complete', content: [] })
    refuse = (body) => Response.json(body, { status: 400 })
    beforeList = async () => {}
  })

  afterEach(async () => {
    await transport.close()
    vi.restoreAllMocks()
  })

  it('Scenario: The call carries the header the tool list asked for', async () => {
    await connectBridged()
    fromClient({ id: 'list', method: 'tools/list' })
    await answerTo('list')

    fromClient(call)

    expect(await answerTo('call')).toHaveProperty('result')
    expect(sent('tools/call')).toHaveLength(1)
  })

  it('Scenario: A client that speaks 2026-07-28 itself gets the header too', async () => {
    // Given a client that sends no handshake, only requests with their own metadata
    const _meta = { 'io.modelcontextprotocol/protocolVersion': VERSION, progressToken: 'progress-1' }
    await connect()

    // When it calls a tool it has not listed
    fromClient({ ...call, params: { ...call.params, _meta } })

    // Then the list the proxy asks for carries that metadata, except the token that names the call
    expect(await answerTo('call')).toHaveProperty('result')
    expect(sent('tools/list')[0].message.params._meta).toEqual({ 'io.modelcontextprotocol/protocolVersion': VERSION })
  })

  it('Scenario: A tool with an invalid annotation is left out, and the others are not', async () => {
    pages = [[{ ...sql('not a token'), name: 'broken' }, sql()]]
    await connectBridged()

    fromClient({ id: 'list', method: 'tools/list' })

    expect((await answerTo('list')).result.tools).toEqual([sql()])
  })

  it('Scenario: A tool the client remembers from an earlier connection is looked up when the server refuses the call', async () => {
    // Given a tool on the second page of a list the client does not ask for
    pages = [[{ name: 'other', inputSchema: { type: 'object' } }], [sql()], [{ name: 'last', inputSchema: { type: 'object' } }]]
    await connectBridged()

    fromClient(call)

    // Then the client sees only the answer to the second attempt
    expect(await answerTo('call')).toHaveProperty('result')
    expect(sent('tools/call')).toHaveLength(2)
    expect(sent('tools/list')).toHaveLength(2)
    expect(sendToClient).toHaveBeenCalledTimes(2)
  })

  it('Scenario: A refusal that arrives on an event stream is looked up as well', async () => {
    // Given a server that has begun to stream its answer before it compares the headers
    refuse = (body) => new Response(`data: ${JSON.stringify(body)}\n\n`, { headers: { 'content-type': 'text/event-stream' } })
    await connectBridged()

    fromClient(call)

    // Then the end of that stream is not reported to the client as an answer that got lost
    expect(await answerTo('call')).toHaveProperty('result')
    expect(sent('tools/call')).toHaveLength(2)
    expect(sendToClient).toHaveBeenCalledTimes(2)
  })

  it('Scenario: A header that was renamed since the tools were listed is picked up', async () => {
    await connectBridged()
    fromClient({ id: 'list', method: 'tools/list' })
    await answerTo('list')
    pages = [[sql('Location')]]
    checkedHeader = 'Mcp-Param-Location'

    fromClient(call)

    expect(await answerTo('call')).toHaveProperty('result')
  })

  it('Scenario: A refusal the tool list does not explain reaches the client', async () => {
    checkedHeader = 'Mcp-Param-Undocumented'
    await connectBridged()

    fromClient({ id: 'list', method: 'tools/list' })
    await answerTo('list')
    fromClient(call)

    expect(await answerTo('call')).toHaveProperty('error.code', -32020)
    expect(sent('tools/call')).toHaveLength(1)
  })

  it('Scenario: A server that refuses the second attempt as well is not asked a third time', async () => {
    checkedHeader = 'Mcp-Param-Undocumented'
    await connectBridged()

    fromClient(call)

    expect(await answerTo('call')).toHaveProperty('error.code', -32020)
    expect(sent('tools/call')).toHaveLength(2)
    expect(sent('tools/list')).toHaveLength(1)
  })

  it('Scenario: A call cancelled while its tool is looked up is not sent again', async () => {
    let release!: () => void
    beforeList = () => new Promise((resolve) => (release = resolve))
    await connectBridged()
    fromClient(call)
    await vi.waitFor(() => expect(sent('tools/list')).toHaveLength(1))

    fromClient({ method: 'notifications/cancelled', params: { requestId: 'call' } })
    release()
    await new Promise((resolve) => setTimeout(resolve, 50))

    expect(sent('tools/call')).toHaveLength(1)
    expect(sent('notifications/cancelled')).toHaveLength(0)
    expect(sendToClient).toHaveBeenCalledTimes(1)
  })

  it('Scenario: The header is on the retry that answers a question from the server', async () => {
    const question = { method: 'sampling/createMessage', params: { messages: [] } }
    answerCall = ({ params }) =>
      params.inputResponses ? { resultType: 'complete', content: [] } : { resultType: 'input_required', inputRequests: { question } }
    await connectBridged()
    fromClient({ id: 'list', method: 'tools/list' })
    await answerTo('list')

    fromClient(call)
    const asked = await vi.waitUntil(() =>
      sendToClient.mock.calls.map(([message]) => message).find(({ method }) => method === question.method),
    )
    fromClient({ id: asked.id, result: { role: 'assistant' } })

    expect(await answerTo('call')).toHaveProperty('result')
    expect(sent('tools/call').map(({ headers }) => headers.get('Mcp-Param-Region'))).toEqual(['us-west1', 'us-west1'])
  })

  it('Scenario: Annotations of a server from before 2026-07-28 mean nothing', async () => {
    // Given a client and a server that spoke 2025-11-25 to each other, and a tool that would be invalid
    pages = [[sql('not a token')]]
    await connect()
    fromClient({ id: 'list', method: 'tools/list', params: {} })

    expect((await answerTo('list')).result.tools).toEqual([sql('not a token')])
  })
})
