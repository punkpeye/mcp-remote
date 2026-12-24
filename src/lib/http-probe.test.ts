import { describe, expect, it, vi } from 'vitest'
import { createServer } from 'node:http'
import { randomUUID } from 'node:crypto'
import type { OAuthClientProvider } from '@modelcontextprotocol/client'
import { connectToRemoteServer } from './utils'

/** What the server knows about one session: whether a DELETE ended it, and how many event streams it has open. */
type SessionState = { ended: boolean; streams: number }

/**
 * A streamable HTTP server that opens a session for every `initialize`, as most do, and keeps a GET
 * event stream open until the client lets go of it.
 */
function createSessionServer() {
  const sessions = new Map<string, SessionState>()

  const server = createServer((request, response) => {
    let body = ''
    request.setEncoding('utf8')
    request.on('data', (chunk: string) => {
      body += chunk
    })
    request.on('end', () => {
      const sessionId = request.headers['mcp-session-id'] as string | undefined
      const session = sessionId ? sessions.get(sessionId) : undefined

      if (request.method === 'DELETE') {
        if (session) session.ended = true
        response.writeHead(session ? 200 : 404).end()
        return
      }
      if (request.method === 'GET') {
        if (!session || session.ended) {
          response.writeHead(404).end()
          return
        }
        session.streams++
        response.on('close', () => session.streams--)
        response.writeHead(200, { 'content-type': 'text/event-stream' })
        response.flushHeaders()
        return
      }

      const message = JSON.parse(body)
      if (message.method !== 'initialize') {
        response.writeHead(202).end()
        return
      }
      const id = randomUUID()
      sessions.set(id, { ended: false, streams: 0 })
      response.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': id })
      response.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: message.id,
          result: { protocolVersion: message.params.protocolVersion, capabilities: {}, serverInfo: { name: 'sessions', version: '1.0.0' } },
        }),
      )
    })
  })

  return {
    sessions,
    async start() {
      await new Promise<void>((resolve, reject) => {
        server.once('error', reject)
        server.listen(0, '127.0.0.1', resolve)
      })
      const address = server.address()
      if (!address || typeof address === 'string') throw new Error('test server did not expose a port')
      return `http://127.0.0.1:${address.port}/mcp`
    },
    async stop() {
      server.closeAllConnections()
      await new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())))
    },
  }
}

const noAuth = async () => {
  throw new Error('the test server should not request OAuth')
}

describe('Feature: The http-first probe', () => {
  it('Scenario: the probe leaves no session of its own open on the server', async () => {
    // Given a server that opens a session for every handshake
    const server = createSessionServer()
    const url = await server.start()

    try {
      // When connecting in proxy mode, where a one-off probe sends the first initialize
      const transport = await connectToRemoteServer(null, url, undefined as unknown as OAuthClientProvider, {}, noAuth, 'http-first')

      // Then the probe's session is ended and its event stream let go of; the connection itself is untouched
      expect(server.sessions.size).toBe(1)
      const [probe] = server.sessions.values()
      await vi.waitFor(() => expect(probe).toEqual({ ended: true, streams: 0 }))

      // And the session the proxy then opens for its client is a separate one, left alone
      await transport.send({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'host', version: '1.0.0' } },
      } as Parameters<typeof transport.send>[0])
      await vi.waitFor(() => expect(server.sessions.size).toBe(2))
      expect([...server.sessions.values()][1]).toEqual({ ended: false, streams: 0 })
      await transport.close()
    } finally {
      await server.stop()
    }
  })
})
