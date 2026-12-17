import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import type { Transport } from '@modelcontextprotocol/client'
import fs from 'fs'
import os from 'os'
import path from 'path'
import { loadInstructionsFile, withLocalInstructions } from './instructions'
import { mcpProxy, parseCommandLineArgs } from './utils'

const SERVER = 'https://example.remote/server'

describe('Feature: Instructions from --instructions-file', () => {
  let dir: string

  /** Writes an instructions file and returns its path. */
  const instructionsFile = (contents: string) => {
    const file = path.join(dir, 'instructions.md')
    fs.writeFileSync(file, contents)
    return file
  }

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-remote-instructions-'))
  })

  afterEach(async () => {
    // Loaded instructions are module state, so a scenario must not leave its own behind
    await loadInstructionsFile([])
    fs.rmSync(dir, { recursive: true, force: true })
  })

  describe('Reading the flag', () => {
    it('Scenario: The flag and its path are taken out of the arguments', async () => {
      const args = [SERVER, '--instructions-file', instructionsFile('Prefer the search tool.'), '3334']

      await loadInstructionsFile(args)

      // Then the callback port is where it would be had the flag never been there
      expect(args).toEqual([SERVER, '3334'])
      expect(withLocalInstructions({})).toEqual({ instructions: 'Prefer the search tool.' })
    })

    it('Scenario: A path directly after the server URL is not taken for the callback port', async () => {
      const result = await parseCommandLineArgs(
        [SERVER, '--instructions-file', instructionsFile('Prefer the search tool.'), '3334'],
        'usage',
      )

      expect(result.specifiedPort).toBe(3334)
    })

    it('Scenario: Surrounding whitespace in the file is dropped', async () => {
      await loadInstructionsFile([SERVER, '--instructions-file', instructionsFile('\n\n  Prefer the search tool.\n\n')])

      expect(withLocalInstructions({})).toEqual({ instructions: 'Prefer the search tool.' })
    })

    it('Scenario: A file that cannot be read is fatal', async () => {
      // Carrying on would start a session without the guidance it was configured to have
      await expect(loadInstructionsFile([SERVER, '--instructions-file', path.join(dir, 'missing.md')])).rejects.toThrow(
        /Could not read the instructions file/,
      )
    })

    it('Scenario: A flag with no path is fatal', async () => {
      await expect(loadInstructionsFile([SERVER, '--instructions-file'])).rejects.toThrow(/requires a path/)
      await expect(loadInstructionsFile([SERVER, '--instructions-file', '--debug'])).rejects.toThrow(/requires a path/)
    })

    it('Scenario: The flag given twice is fatal', async () => {
      const file = instructionsFile('Prefer the search tool.')

      await expect(loadInstructionsFile([SERVER, '--instructions-file', file, '--instructions-file', file])).rejects.toThrow(/only once/)
    })

    it('Scenario: An empty file is reported and ignored', async () => {
      const logged: string[] = []

      await loadInstructionsFile([SERVER, '--instructions-file', instructionsFile('  \n')], (message) => void logged.push(message))

      expect(logged.join('\n')).toContain('is empty')
      expect(withLocalInstructions({ instructions: 'From the server.' })).toEqual({ instructions: 'From the server.' })
    })

    it('Scenario: Parsing again without the flag clears what was loaded', async () => {
      await loadInstructionsFile([SERVER, '--instructions-file', instructionsFile('Prefer the search tool.')])

      await loadInstructionsFile([SERVER])

      expect(withLocalInstructions({ instructions: 'From the server.' })).toEqual({ instructions: 'From the server.' })
    })
  })

  describe('Adding them to a handshake result', () => {
    it('Scenario: A result is left alone when no file was given', () => {
      const result = { protocolVersion: '2025-11-25', instructions: 'From the server.' }

      expect(withLocalInstructions(result)).toBe(result)
    })

    it('Scenario: Local instructions go ahead of what the server sent', async () => {
      await loadInstructionsFile([SERVER, '--instructions-file', instructionsFile('Prefer the search tool.')])

      // Ahead, so a client that cuts the field short cuts the server's text rather than this
      expect(withLocalInstructions({ protocolVersion: '2025-11-25', instructions: '  From the server.\n' })).toEqual({
        protocolVersion: '2025-11-25',
        instructions: 'Prefer the search tool.\n\nFrom the server.',
      })
    })

    it('Scenario: Instructions that are not a string are replaced rather than joined', async () => {
      await loadInstructionsFile([SERVER, '--instructions-file', instructionsFile('Prefer the search tool.')])

      expect(withLocalInstructions({ instructions: { not: 'a string' } })).toEqual({ instructions: 'Prefer the search tool.' })
    })
  })

  describe('Through the proxy', () => {
    const INITIALIZE = {
      jsonrpc: '2.0' as const,
      method: 'initialize',
      // Zero on purpose: an id a falsy check would mistake for a notification
      id: 0,
      params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'desktop-host', version: '0.1.0' } },
    }

    const clientTransport = (sent: any[]) =>
      ({
        send: vi.fn(async (message: any) => {
          sent.push(message)
        }),
        close: vi.fn().mockResolvedValue(undefined),
        start: vi.fn().mockResolvedValue(undefined),
        onmessage: vi.fn(),
        onclose: vi.fn(),
        onerror: vi.fn(),
      }) as unknown as Transport

    /** A remote transport that answers whatever `respond` decides, on the next turn of the loop. */
    const serverTransport = (respond: (message: any) => any | undefined) => {
      const transport: any = {
        send: vi.fn(async (message: any) => {
          const reply = respond(message)
          if (reply) queueMicrotask(() => transport.onmessage?.(reply))
        }),
        close: vi.fn().mockResolvedValue(undefined),
        start: vi.fn().mockResolvedValue(undefined),
        setProtocolVersion: vi.fn(),
        onmessage: vi.fn(),
        onclose: vi.fn(),
        onerror: vi.fn(),
      }
      return transport
    }

    const answering = (method: string, result: any) => (message: any) =>
      message.method === method ? { jsonrpc: '2.0', id: message.id, result } : undefined

    it("Scenario: A forwarded handshake result carries them ahead of the server's own", async () => {
      await loadInstructionsFile([SERVER, '--instructions-file', instructionsFile('Prefer the search tool.')])
      const clientSent: any[] = []
      const transportToClient = clientTransport(clientSent)
      const transportToServer = serverTransport(
        answering('initialize', { protocolVersion: '2025-11-25', capabilities: {}, instructions: 'From the server.' }),
      )
      mcpProxy({ transportToClient, transportToServer, ignoredTools: [] })

      transportToClient.onmessage?.(INITIALIZE as any)

      await vi.waitFor(() => expect(clientSent).toHaveLength(1))
      expect(clientSent[0]).toMatchObject({ id: 0, result: { instructions: 'Prefer the search tool.\n\nFrom the server.' } })
    })

    it('Scenario: A server with none of its own still delivers them', async () => {
      await loadInstructionsFile([SERVER, '--instructions-file', instructionsFile('Prefer the search tool.')])
      const clientSent: any[] = []
      const transportToClient = clientTransport(clientSent)
      const transportToServer = serverTransport(answering('initialize', { protocolVersion: '2025-11-25', capabilities: {} }))
      mcpProxy({ transportToClient, transportToServer, ignoredTools: [] })

      transportToClient.onmessage?.(INITIALIZE as any)

      await vi.waitFor(() => expect(clientSent).toHaveLength(1))
      expect(clientSent[0].result.instructions).toBe('Prefer the search tool.')
    })

    it('Scenario: A handshake the server refuses is passed on as the error it was', async () => {
      await loadInstructionsFile([SERVER, '--instructions-file', instructionsFile('Prefer the search tool.')])
      const clientSent: any[] = []
      const transportToClient = clientTransport(clientSent)
      const transportToServer = serverTransport((message) =>
        message.method === 'initialize'
          ? { jsonrpc: '2.0', id: message.id, error: { code: -32602, message: 'Unsupported protocol version' } }
          : undefined,
      )
      mcpProxy({ transportToClient, transportToServer, ignoredTools: [] })

      transportToClient.onmessage?.(INITIALIZE as any)

      await vi.waitFor(() => expect(clientSent).toHaveLength(1))
      expect(clientSent[0]).toEqual({ jsonrpc: '2.0', id: 0, error: { code: -32602, message: 'Unsupported protocol version' } })
    })

    it('Scenario: The handshake synthesized for a 2026-07-28 server carries them too', async () => {
      // That server has no `initialize` to add to: the proxy answers the handshake itself, from
      // what `server/discover` advertised
      await loadInstructionsFile([SERVER, '--instructions-file', instructionsFile('Prefer the search tool.')])
      const clientSent: any[] = []
      const transportToClient = clientTransport(clientSent)
      const transportToServer = serverTransport(
        answering('server/discover', { supportedVersions: ['2026-07-28'], capabilities: { tools: {} }, instructions: 'From the server.' }),
      )
      mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

      transportToClient.onmessage?.(INITIALIZE as any)

      await vi.waitFor(() => expect(clientSent).toHaveLength(1))
      expect(clientSent[0]).toMatchObject({ id: 0, result: { instructions: 'Prefer the search tool.\n\nFrom the server.' } })
    })

    it('Scenario: A client speaking 2026-07-28 natively finds them in its own server/discover result', async () => {
      // Such a client sends no `initialize`: it asks the server to describe itself, and the answer
      // is forwarded rather than synthesized
      await loadInstructionsFile([SERVER, '--instructions-file', instructionsFile('Prefer the search tool.')])
      const clientSent: any[] = []
      const transportToClient = clientTransport(clientSent)
      const transportToServer = serverTransport(
        answering('server/discover', { supportedVersions: ['2026-07-28'], capabilities: { tools: {} }, instructions: 'From the server.' }),
      )
      mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

      transportToClient.onmessage?.({
        jsonrpc: '2.0',
        method: 'server/discover',
        id: 'discover-1',
        params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' } },
      } as any)

      await vi.waitFor(() => expect(clientSent).toHaveLength(1))
      expect(clientSent[0]).toMatchObject({ id: 'discover-1', result: { instructions: 'Prefer the search tool.\n\nFrom the server.' } })
    })
  })
})
