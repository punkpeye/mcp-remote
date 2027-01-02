import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import type { StdioClientTransport } from '@modelcontextprotocol/client/stdio'
import { createServer, type IncomingMessage, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { randomUUID } from 'node:crypto'
import { createMCPClient, listTools, type MCPClient } from './utils.js'

const readBody = async (req: IncomingMessage) => {
  const chunks: Buffer[] = []
  for await (const chunk of req) chunks.push(chunk as Buffer)
  return Buffer.concat(chunks).toString('utf-8')
}

/**
 * What a remote server is left holding after a host quits.
 *
 * The streamable HTTP binding has a client that is done with a session end it with a DELETE. A host
 * that quits closes the proxy's stdin, and the proxy used to close its connection to the server
 * without saying so: the session it had been using stayed open on the server until the server got
 * round to expiring it, along with any request still running in it.
 */
describe('a host that quits', () => {
  let server: Server
  let url: string
  /** Every session the server handed out, and whether a DELETE has ended it. */
  let sessions: Map<string, 'open' | 'ended'>
  /** The sessions the host's own requests were served in. */
  let served: Set<string>
  let host: MCPClient | null = null

  beforeEach(async () => {
    sessions = new Map()
    served = new Set()
    server = createServer(async (req, res) => {
      const sessionId = req.headers['mcp-session-id'] as string | undefined
      if (req.method === 'DELETE') {
        if (sessionId && sessions.get(sessionId) === 'open') sessions.set(sessionId, 'ended')
        res.writeHead(sessionId && sessions.has(sessionId) ? 200 : 404).end()
        return
      }
      if (req.method !== 'POST') {
        res.writeHead(405).end()
        return
      }

      const message = JSON.parse(await readBody(req))
      if (message.method === 'initialize') {
        const id = randomUUID()
        sessions.set(id, 'open')
        res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': id })
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: message.id,
            result: {
              protocolVersion: message.params.protocolVersion,
              capabilities: { tools: {} },
              serverInfo: { name: 'sessions', version: '1.0.0' },
            },
          }),
        )
        return
      }
      if (!sessionId || sessions.get(sessionId) !== 'open') {
        res.writeHead(404).end()
        return
      }
      if (message.id === undefined) {
        res.writeHead(202).end()
        return
      }
      if (message.method === 'tools/list') served.add(sessionId)
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ jsonrpc: '2.0', id: message.id, result: message.method === 'tools/list' ? { tools: [] } : {} }))
    })
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/mcp`
  })

  afterEach(async () => {
    // Still set only when the test failed before its host could quit
    await host?.cleanup()
    host = null
    server.closeAllConnections()
    await new Promise<void>((resolve) => server.close(() => resolve()))
  })

  it('ends the session it was using on the server', async () => {
    host = await createMCPClient(url, ['--transport', 'http-only'])
    await listTools(host.client)
    const used = [...served]
    expect(used).toHaveLength(1)
    expect(sessions.get(used[0])).toBe('open')

    // The host quits the way the SDK's stdio client does: it closes stdin and waits for the process to exit
    await host.cleanup()
    host = null

    expect(sessions.get(used[0])).toBe('ended')
  }, 30_000)

  it.each(['SIGTERM', 'SIGHUP'] as const)(
    'ends the session when the proxy is stopped with %s',
    async (signal) => {
      host = await createMCPClient(url, ['--transport', 'http-only'])
      await listTools(host.client)
      const used = [...served]
      expect(used).toHaveLength(1)

      const exited = new Promise<void>((resolve) => (host!.client.onclose = resolve))
      process.kill((host.client.transport as StdioClientTransport).pid!, signal)
      await exited

      expect(sessions.get(used[0])).toBe('ended')
    },
    30_000,
  )
})
