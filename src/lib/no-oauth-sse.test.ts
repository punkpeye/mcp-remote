import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { connectToRemoteServer, parseCommandLineArgs } from './utils'

describe('connectToRemoteServer with --no-oauth over SSE', () => {
  let server: Server
  let url: string

  beforeEach(async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    server = createServer((_req, res) => {
      res.writeHead(401).end()
    })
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
})
