import { createServer, type RequestListener, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { Client } from '@modelcontextprotocol/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { connectToRemoteServer, parseCommandLineArgs } from './utils'

describe('connectToRemoteServer with --no-oauth over SSE', () => {
  let server: Server
  let url: string
  let answer: RequestListener

  beforeEach(async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    answer = (_req, res) => {
      res.writeHead(401).end()
    }
    server = createServer((req, res) => answer(req, res))
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/sse`
  })

  afterEach(async () => {
    server.closeAllConnections()
    await new Promise<void>((resolve) => server.close(() => resolve()))
    // The flag is process-wide; parse again so it cannot leak to later tests
    await parseCommandLineArgs([url], 'usage')
    vi.restoreAllMocks()
  })

  it.each(['sse-only', 'sse-first'] as const)('rejects a 401 without starting auth (%s)', async (strategy) => {
    await parseCommandLineArgs([url, '--no-oauth'], 'usage')
    const authInitializer = vi.fn()

    await expect(connectToRemoteServer(null, url, undefined, {}, authInitializer, strategy)).rejects.toThrow(/--no-oauth is set/)
    expect(authInitializer).not.toHaveBeenCalled()
  })

  it('rejects a 401 from the stream that http-first falls back to', async () => {
    answer = (req, res) => {
      res.writeHead(req.method === 'POST' ? 405 : 401).end()
    }
    await parseCommandLineArgs([url, '--no-oauth'], 'usage')
    const authInitializer = vi.fn()

    await expect(connectToRemoteServer(null, url, undefined, {}, authInitializer, 'http-first')).rejects.toThrow(/--no-oauth is set/)
    expect(authInitializer).not.toHaveBeenCalled()
  })

  it('rejects a 401 to the first message on a stream that did open', async () => {
    answer = (req, res) => {
      if (req.method === 'POST') {
        res.writeHead(401).end('Unauthorized')
        return
      }
      res.writeHead(200, { 'Content-Type': 'text/event-stream' })
      res.write('event: endpoint\ndata: /messages\n\n')
    }
    await parseCommandLineArgs([url, '--no-oauth'], 'usage')
    const authInitializer = vi.fn()
    const client = new Client({ name: 'test', version: '0.0.0' })

    await expect(connectToRemoteServer(client, url, undefined, {}, authInitializer, 'sse-only')).rejects.toThrow(/--no-oauth is set/)
    expect(authInitializer).not.toHaveBeenCalled()
  })
})
