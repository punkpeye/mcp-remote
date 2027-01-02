import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import {
  connectToRemoteServer,
  encodeMcpHeaderValue,
  parseCommandLineArgs,
  shouldIncludeTool,
  mcpProxy,
  setupOAuthCallbackServerWithLongPoll,
  getServerUrlHash,
  calculateDefaultPort,
  mergeHeaders,
  parseSecondsOption,
  parseAuthorizeParams,
  fetchWithMcpHeaders,
  discoverOAuthServerInfo,
  buildRedirectUrl,
  headersWithHeaderCommand,
} from './utils'
import { getConfigDir } from './mcp-auth-config'
import { Headers as UndiciHeaders } from 'undici'
import {
  Client,
  OAuthError,
  OAuthErrorCode,
  parseErrorResponse,
  SdkErrorCode,
  SdkHttpError,
  UnauthorizedError,
} from '@modelcontextprotocol/client'
import type { OAuthClientProvider } from '@modelcontextprotocol/client'
import type { Transport } from '@modelcontextprotocol/client'
import { EventEmitter } from 'events'
import { createServer, type ServerResponse } from 'node:http'

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms))
import net from 'net'
import fs from 'fs'
import os from 'os'
import path from 'path'

// All sanitizeUrl tests have been moved to the strict-url-sanitise package

describe('Feature: Command Line Arguments Parsing', () => {
  it('Scenario: Show help without parsing server URL', async () => {
    // Given command line arguments with only the help flag
    const stdoutSpy = vi.spyOn(process.stdout, 'write').mockImplementation((() => true) as any)
    const exitSpy = vi.spyOn(process, 'exit').mockImplementation((code?: string | number | null | undefined) => {
      throw new Error(`process.exit:${code}`)
    })

    // When parsing the command line arguments
    await expect(parseCommandLineArgs(['--help'], 'test usage')).rejects.toThrow('process.exit:0')

    // Then usage should be written before URL validation
    expect(stdoutSpy).toHaveBeenCalledWith('test usage\n')

    stdoutSpy.mockRestore()
    exitSpy.mockRestore()
  })

  it('Scenario: Show version without parsing server URL', async () => {
    // Given command line arguments with only the version flag
    const stdoutSpy = vi.spyOn(process.stdout, 'write').mockImplementation((() => true) as any)
    const exitSpy = vi.spyOn(process, 'exit').mockImplementation((code?: string | number | null | undefined) => {
      throw new Error(`process.exit:${code}`)
    })

    // When parsing the command line arguments
    await expect(parseCommandLineArgs(['--version'], 'test usage')).rejects.toThrow('process.exit:0')

    // Then the version should be written before URL validation
    expect(stdoutSpy).toHaveBeenCalledWith(expect.stringMatching(/^\d+\.\d+\.\d+\n$/))

    stdoutSpy.mockRestore()
    exitSpy.mockRestore()
  })

  it('Scenario: Parse basic server URL', async () => {
    // Given command line arguments with only a server URL
    const args = ['https://example.com/sse']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the server URL should be correctly extracted
    expect(result.serverUrl).toBe('https://example.com/sse')
    expect(typeof result.serverUrl).toBe('string')
  })

  it('Scenario: Parse server URL with callback port', async () => {
    // Given command line arguments with server URL and port
    const args = ['https://example.com/sse', '3000']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then both server URL and callback port should be correctly extracted
    expect(result.serverUrl).toBe('https://example.com/sse')
    expect(result.callbackPort).toBe(3000)
  })

  it('Scenario: Default to the standard callback path when --callback-path is absent', async () => {
    // Given command line arguments without a callback path
    const args = ['https://example.com/sse']

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, 'test usage')

    // Then the standard callback path should be used
    expect(result.callbackPath).toBe('/oauth/callback')
  })

  it('Scenario: Parse server URL with callback path', async () => {
    // Given command line arguments with a custom callback path
    const args = ['https://example.com/sse', '--callback-path', '/custom-callback']

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, 'test usage')

    // Then both server URL and callback path should be correctly extracted
    expect(result.serverUrl).toBe('https://example.com/sse')
    expect(result.callbackPath).toBe('/custom-callback')
  })

  it('Scenario: Parse a client metadata document URL', async () => {
    // Given a URL serving this client's metadata document (SEP-991)
    const args = ['https://example.com/sse', '--client-metadata-url', 'https://example.com/.well-known/oauth-client-metadata']

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, 'test usage')

    // Then it is carried through to the OAuth client provider
    expect(result.clientMetadataUrl).toBe('https://example.com/.well-known/oauth-client-metadata')
  })

  it('Scenario: Ignore a client metadata URL an authorization server would reject', async () => {
    // Given URLs failing the two rules SEP-991 imposes: HTTPS, and a path to distinguish
    // the client id from the origin serving it, or a rule of the Client ID Metadata Document
    // draft (section 3): no credentials, no fragment, no dot segments
    const logged: string[] = []
    const spy = vi.spyOn(console, 'error').mockImplementation((...a: unknown[]) => void logged.push(a.join(' ')))
    for (const url of [
      'http://example.com/client-metadata',
      'https://example.com/',
      'https://example.com',
      'not-a-url',
      'https://user:secret@example.com/client-metadata',
      'https://example.com/client-metadata#main',
      'https://example.com/a/../client-metadata',
      'https://example.com/./client-metadata',
    ]) {
      const result = await parseCommandLineArgs(['https://example.com/sse', '--client-metadata-url', url], 'test usage')

      // Then it is dropped here, rather than thrown from inside the sign-in
      expect(result.clientMetadataUrl).toBeUndefined()
    }
    spy.mockRestore()

    // And the warning does not put the password in the host's log
    expect(logged.filter((line) => line.includes('--client-metadata-url'))).toHaveLength(8)
    expect(logged.join('\n')).not.toContain('secret')
  })

  it('Scenario: Register dynamically when no client metadata URL is given', async () => {
    const result = await parseCommandLineArgs(['https://example.com/sse'], 'test usage')

    expect(result.clientMetadataUrl).toBeUndefined()
  })

  it('Scenario: Ask for the ID token to be sent as the bearer credential', async () => {
    const result = await parseCommandLineArgs(['https://example.com/sse', '--use-id-token'], 'test usage')

    expect(result.useIdToken).toBe(true)
  })

  it('Scenario: Send the access token when nothing asks otherwise', async () => {
    const result = await parseCommandLineArgs(['https://example.com/sse'], 'test usage')

    expect(result.useIdToken).toBe(false)
  })

  it('Scenario: Ask to sign in without a browser on this machine', async () => {
    const result = await parseCommandLineArgs(['https://example.com/sse', '--device-code'], 'test usage')

    expect(result.useDeviceCode).toBe(true)
  })

  it('Scenario: Use the browser flow when nothing asks otherwise', async () => {
    const result = await parseCommandLineArgs(['https://example.com/sse'], 'test usage')

    expect(result.useDeviceCode).toBe(false)
    expect(result.useClientCredentials).toBe(false)
  })

  it('Scenario: Ask to sign in as the software itself, with no user at all', async () => {
    const result = await parseCommandLineArgs(['https://example.com/sse', '--client-credentials'], 'test usage')

    expect(result.useClientCredentials).toBe(true)
  })

  it('Scenario: Use an explicit token endpoint for client credentials without discovery', async () => {
    const result = await parseCommandLineArgs(
      ['https://example.com/mcp', '--client-credentials', '--token-endpoint', 'https://auth.example.com/oauth/token'],
      'test usage',
    )

    expect(result.tokenEndpoint).toBe('https://auth.example.com/oauth/token')
  })

  it('Scenario: Refuse an explicit token endpoint for a user authorization flow', async () => {
    await expect(
      parseCommandLineArgs(['https://example.com/mcp', '--token-endpoint', 'https://auth.example.com/oauth/token'], 'test usage'),
    ).rejects.toThrow('--client-credentials')
  })

  it('Scenario: Refuse to send client credentials to an insecure remote token endpoint', async () => {
    await expect(
      parseCommandLineArgs(
        ['https://example.com/mcp', '--client-credentials', '--token-endpoint', 'http://auth.example.com/oauth/token'],
        'test usage',
      ),
    ).rejects.toThrow('must use HTTPS')
  })

  it('Scenario: Skip OAuth discovery when a client-credentials token endpoint is explicit', async () => {
    const fetchMock = vi.fn()
    vi.stubGlobal('fetch', fetchMock)

    const result = await discoverOAuthServerInfo('https://example.com/mcp', {}, 'https://auth.example.com/oauth/token')

    expect(fetchMock).not.toHaveBeenCalled()
    expect(result).toEqual({
      authorizationServerUrl: 'https://auth.example.com',
      authorizationServerMetadata: {
        issuer: 'https://auth.example.com',
        token_endpoint: 'https://auth.example.com/oauth/token',
      },
    })
    vi.unstubAllGlobals()
  })

  it('Scenario: Take a client secret from the environment rather than the command line', async () => {
    // A secret in argv is readable by every other process on the machine
    vi.stubEnv('MCP_TEST_SECRET', 's3cr3t')

    const result = await parseCommandLineArgs(
      ['https://example.com/sse', '--static-oauth-client-info', '{"client_id":"c1","client_secret":"${MCP_TEST_SECRET}"}'],
      'test usage',
    )

    expect(result.staticOAuthClientInfo).toEqual({ client_id: 'c1', client_secret: 's3cr3t' })
    vi.unstubAllEnvs()
  })

  it('Scenario: Take a client secret that contains JSON syntax from the environment', async () => {
    // Given secrets with a quote, and with a backslash that would start a valid JSON escape
    vi.stubEnv('MCP_TEST_QUOTE', 'a"b')
    vi.stubEnv('MCP_TEST_BACKSLASH', 'a\\nb')

    for (const [name, secret] of [
      ['MCP_TEST_QUOTE', 'a"b'],
      ['MCP_TEST_BACKSLASH', 'a\\nb'],
    ]) {
      const result = await parseCommandLineArgs(
        ['https://example.com/sse', '--static-oauth-client-info', `{"client_id":"c1","client_secret":"\${${name}}"}`],
        'test usage',
      )

      // Then each one arrives as it is set
      expect(result.staticOAuthClientInfo).toEqual({ client_id: 'c1', client_secret: secret })
    }
    vi.unstubAllEnvs()
  })

  it('Scenario: Take the whole client information document from the environment', async () => {
    vi.stubEnv('MCP_TEST_CLIENT_INFO', '{"client_id":"c1","client_secret":"a\\"b"}')

    const result = await parseCommandLineArgs(
      ['https://example.com/sse', '--static-oauth-client-info', '${MCP_TEST_CLIENT_INFO}'],
      'test usage',
    )

    expect(result.staticOAuthClientInfo).toEqual({ client_id: 'c1', client_secret: 'a"b' })
    vi.unstubAllEnvs()
  })

  it('Scenario: Expand a placeholder in a field name of the client information', async () => {
    vi.stubEnv('MCP_TEST_FIELD', 'client_secret')

    const result = await parseCommandLineArgs(
      ['https://example.com/sse', '--static-oauth-client-info', '{"client_id":"c1","${MCP_TEST_FIELD}":"s3cr3t"}'],
      'test usage',
    )

    expect(result.staticOAuthClientInfo).toEqual({ client_id: 'c1', client_secret: 's3cr3t' })
    vi.unstubAllEnvs()
  })

  it('Scenario: Refuse a whole client information document placed inside quotes', async () => {
    // It would otherwise become a string, and the sign-in would go ahead without a client_id
    vi.stubEnv('MCP_TEST_CLIENT_INFO', '{"client_id":"c1"}')

    await expect(
      parseCommandLineArgs(['https://example.com/sse', '--static-oauth-client-info', '"${MCP_TEST_CLIENT_INFO}"'], 'test usage'),
    ).rejects.toThrow('Could not parse the static OAuth client information')
    vi.unstubAllEnvs()
  })

  it('Scenario: Keep credentials for a metadata document client apart from registered ones', async () => {
    // Given the same server reached once by registration and once by metadata document
    const registered = await parseCommandLineArgs(['https://example.com/sse'], 'test usage')
    const byDocument = await parseCommandLineArgs(
      ['https://example.com/sse', '--client-metadata-url', 'https://client.example.com/metadata'],
      'test usage',
    )

    // Then they do not share a token store: a refresh token belongs to the client that
    // obtained it, so the other client cannot renew it
    expect(byDocument.serverUrlHash).not.toBe(registered.serverUrlHash)
  })

  it('Scenario: Ignore a callback path that is not rooted', async () => {
    // Given a callback path the callback server cannot route back to the redirect URI we would advertise
    const args = ['https://example.com/sse', '--callback-path', 'custom-callback']

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, 'test usage')

    // Then the standard callback path should be kept
    expect(result.callbackPath).toBe('/oauth/callback')
  })

  it('Scenario: Ignore a callback path that shadows the long-poll endpoint', async () => {
    // Given a callback path that collides with the endpoint secondary instances poll
    const args = ['https://example.com/sse', '--callback-path', '/wait-for-auth']

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, 'test usage')

    // Then the standard callback path should be kept
    expect(result.callbackPath).toBe('/oauth/callback')
  })

  it('Scenario: Parse localhost URL with HTTP protocol', async () => {
    // Given command line arguments with localhost HTTP URL
    const args = ['http://localhost:8080/sse']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the localhost HTTP URL should be accepted
    expect(result.serverUrl).toBe('http://localhost:8080/sse')
  })

  it('Scenario: Parse 127.0.0.1 URL with HTTP protocol', async () => {
    // Given command line arguments with 127.0.0.1 HTTP URL
    const args = ['http://127.0.0.1:8080/sse']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the 127.0.0.1 HTTP URL should be accepted
    expect(result.serverUrl).toBe('http://127.0.0.1:8080/sse')
  })

  it('Scenario: Parse single custom header', async () => {
    // Given command line arguments with a custom header
    const args = ['https://example.com/sse', '--header', 'foo: taz']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the custom header should be correctly parsed
    expect(result.serverUrl).toBe('https://example.com/sse')
    expect(result.headers).toEqual({ foo: 'taz' })
  })

  it('Scenario: Parse multiple custom headers', async () => {
    // Given command line arguments with multiple custom headers
    const args = ['https://example.com/sse', '--header', 'Authorization: Bearer token123', '--header', 'Content-Type: application/json']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then all custom headers should be correctly parsed
    expect(result.serverUrl).toBe('https://example.com/sse')
    expect(result.headers).toEqual({
      Authorization: 'Bearer token123',
      'Content-Type': 'application/json',
    })
  })

  it('Scenario: Isolate credentials by the expanded values of custom headers', async () => {
    vi.stubEnv('MCP_TEST_TENANT', 'tenant-a')
    const tenantA = await parseCommandLineArgs(['https://example.com/sse', '--header', 'X-Tenant: ${MCP_TEST_TENANT}'], 'test usage')

    vi.stubEnv('MCP_TEST_TENANT', 'tenant-b')
    const tenantB = await parseCommandLineArgs(['https://example.com/sse', '--header', 'X-Tenant: ${MCP_TEST_TENANT}'], 'test usage')
    const literalA = await parseCommandLineArgs(['https://example.com/sse', '--header', 'X-Tenant: tenant-a'], 'test usage')

    expect(tenantA.headers).toEqual({ 'X-Tenant': 'tenant-a' })
    expect(tenantB.headers).toEqual({ 'X-Tenant': 'tenant-b' })
    expect(tenantA.serverUrlHash).not.toBe(tenantB.serverUrlHash)
    expect(tenantA.serverUrlHash).toBe(literalA.serverUrlHash)
    vi.unstubAllEnvs()
  })

  it('Scenario: Never log custom header values', async () => {
    // Given a header carrying a secret
    const logSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    const args = ['https://example.com/sse', '--header', 'Authorization: Bearer super-secret-token']

    // When parsing the command line arguments
    await parseCommandLineArgs(args, 'test usage')

    // Then the header name is logged but the secret never is
    const logged = logSpy.mock.calls.map((c) => c.map(String).join(' ')).join('\n')
    expect(logged).toContain('Authorization')
    expect(logged).not.toContain('super-secret-token')

    logSpy.mockRestore()
  })

  it('Scenario: Read headers from a file', async () => {
    // Given a header file, which is how you keep a credential out of the process arguments
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-remote-headers-'))
    const file = path.join(dir, 'headers.txt')
    fs.writeFileSync(
      file,
      ['# credentials for the example server', 'Authorization: Bearer secret-token', 'X-Tenant:acme', '', '  '].join('\n'),
    )

    const result = await parseCommandLineArgs(['https://example.remote/server', '--header-file', file], 'usage')

    // Then comments and blank lines are skipped, and values are trimmed as --header trims them
    expect(result.headers).toEqual({ Authorization: 'Bearer secret-token', 'X-Tenant': 'acme' })
    fs.rmSync(dir, { recursive: true, force: true })
  })

  it('Scenario: Later headers replace earlier ones regardless of case', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-remote-headers-'))
    const file = path.join(dir, 'headers.txt')
    fs.writeFileSync(file, ['authorization: Bearer a', 'X-Tenant: from-file', 'x-api-key: first', 'X-Api-Key: second'].join('\n'))

    try {
      const args = [
        'https://example.remote/server',
        '--header',
        'x-tenant: from-flag',
        '--header-file',
        file,
        '--header',
        'Authorization: Bearer b',
      ]
      const result = await parseCommandLineArgs(args, 'usage')

      expect(result.headers).toEqual({
        Authorization: 'Bearer b',
        'X-Tenant': 'from-file',
        'X-Api-Key': 'second',
      })
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('Scenario: Read files saved with a UTF-8 byte order mark', async () => {
    // Given files as Windows PowerShell 5.1 writes them with `-Encoding UTF8` or `Out-File`
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-remote-bom-'))
    const headerFile = path.join(dir, 'headers.txt')
    const infoFile = path.join(dir, 'client-info.json')
    const metadataFile = path.join(dir, 'client-metadata.json')
    fs.writeFileSync(headerFile, '\uFEFFAuthorization: Bearer secret-token\r\nX-Tenant: acme\r\n')
    fs.writeFileSync(infoFile, '\uFEFF' + JSON.stringify({ client_id: 'pinned', client_secret: 's3cret' }))
    fs.writeFileSync(
      metadataFile,
      '\uFEFF' + JSON.stringify({ client_name: 'عميل mcp-remote', redirect_uris: ['http://localhost:3334/oauth/callback'] }),
    )

    // When the command line points at them
    const result = await parseCommandLineArgs(
      [
        'https://example.remote/server',
        '--header-file',
        headerFile,
        '--static-oauth-client-info',
        `@${infoFile}`,
        '--static-oauth-client-metadata',
        `@${metadataFile}`,
      ],
      'usage',
    )

    // Then the first line of the header file keeps its name and the JSON files parse
    expect(result.headers).toEqual({ Authorization: 'Bearer secret-token', 'X-Tenant': 'acme' })
    expect(result.staticOAuthClientInfo).toEqual({ client_id: 'pinned', client_secret: 's3cret' })
    expect(result.staticOAuthClientMetadata).toMatchObject({ client_name: 'عميل mcp-remote' })
    fs.rmSync(dir, { recursive: true, force: true })
  })

  it('Scenario: A header file that cannot be read is fatal', async () => {
    // Carrying on would send the request unauthenticated and surface far from the real mistake
    await expect(parseCommandLineArgs(['https://example.remote/server', '--header-file', '/nope/missing.txt'], 'usage')).rejects.toThrow(
      /Could not read the header file/,
    )
  })

  it('Scenario: Headers from --header-command are fetched at startup and kept out of the fixed headers', async () => {
    const command = `node -e "process.stdout.write('Authorization: Bearer from-command')"`

    const result = await parseCommandLineArgs(
      ['https://example.remote/server', '--header-command', command, '--header', 'X-Tenant: acme'],
      'usage',
    )

    // The fixed headers key the credential cache, and a command's output changes on every run
    expect(result.headers).toEqual({ 'X-Tenant': 'acme' })
    expect(headersWithHeaderCommand(result.headers)).toEqual({ 'X-Tenant': 'acme', Authorization: 'Bearer from-command' })

    // Parsing again without the flag clears it, so it cannot leak into a later configuration
    await parseCommandLineArgs(['https://example.remote/server'], 'usage')
    expect(headersWithHeaderCommand({})).toEqual({})
  })

  it('Scenario: A --header-command that fails at startup is fatal', async () => {
    const command = `node -e "process.exit(2)"`
    await expect(parseCommandLineArgs(['https://example.remote/server', '--header-command', command], 'usage')).rejects.toThrow(
      /--header-command exited with code 2/,
    )
  })

  it('Scenario: --header-command can be given only once', async () => {
    const command = `node -e "process.stdout.write('A: 1')"`
    await expect(
      parseCommandLineArgs(['https://example.remote/server', '--header-command', command, '--header-command', command], 'usage'),
    ).rejects.toThrow(/only once/)
  })

  it('Scenario: --negotiate cannot be combined with --header-command, which is then never run', async () => {
    const command = `node -e "process.exit(2)"`
    await expect(
      parseCommandLineArgs(['https://example.remote/server', '--negotiate', '--header-command', command], 'usage'),
    ).rejects.toThrow(/--negotiate cannot be combined with --header-command/)
  })

  it('Scenario: --negotiate without the kerberos package is fatal, and says how to install it', async () => {
    // The package is optional and not installed here
    await expect(parseCommandLineArgs(['https://example.remote/server', '--negotiate'], 'usage')).rejects.toThrow(
      /needs the optional 'kerberos' package/,
    )
  })

  it('Scenario: --negotiate-spn needs --negotiate, and a service/host value', async () => {
    await expect(parseCommandLineArgs(['https://example.remote/server', '--negotiate-spn', 'HTTP/web01'], 'usage')).rejects.toThrow(
      /only applies together with --negotiate/,
    )
    await expect(
      parseCommandLineArgs(['https://example.remote/server', '--negotiate', '--negotiate-spn', 'web01'], 'usage'),
    ).rejects.toThrow(/service\/host or service@host/)
  })

  it('Scenario: --no-oauth is reported back to the caller', async () => {
    const result = await parseCommandLineArgs(['https://example.remote/server', '--no-oauth'], 'usage')
    expect(result.noOAuth).toBe(true)

    const without = await parseCommandLineArgs(['https://example.remote/server'], 'usage')
    expect(without.noOAuth).toBe(false)
  })

  it('Scenario: --no-oauth cannot be combined with options that only apply to an OAuth sign-in', async () => {
    await expect(parseCommandLineArgs(['https://example.remote/server', '--no-oauth', '--device-code'], 'usage')).rejects.toThrow(
      /--no-oauth cannot be combined with --device-code/,
    )
  })

  it('Scenario: A malformed line in a header file is reported without its contents', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-remote-headers-'))
    const file = path.join(dir, 'headers.txt')
    fs.writeFileSync(file, ['Authorization Bearer super-secret', 'X-Ok: fine'].join('\n'))
    const logged: string[] = []
    const spy = vi.spyOn(console, 'error').mockImplementation((...a: unknown[]) => void logged.push(a.join(' ')))

    const result = await parseCommandLineArgs(['https://example.remote/server', '--header-file', file], 'usage')

    // The good line still loads, and the bad one is named by line number - it is where a
    // credential would be if someone forgot the colon
    expect(result.headers).toEqual({ 'X-Ok': 'fine' })
    expect(logged.join('\n')).toContain('line 1')
    expect(logged.join('\n')).not.toContain('super-secret')
    spy.mockRestore()
    fs.rmSync(dir, { recursive: true, force: true })
  })

  it('Scenario: A malformed --header argument is reported without its value', async () => {
    const logged: string[] = []
    const spy = vi.spyOn(console, 'error').mockImplementation((...a: unknown[]) => void logged.push(a.join(' ')))

    await parseCommandLineArgs(['https://example.remote/server', '--header', 'Authorization Bearer super-secret'], 'usage')

    expect(logged.join('\n')).not.toContain('super-secret')
    spy.mockRestore()
  })

  it('Scenario: Ignore invalid header format', async () => {
    // Given command line arguments with an invalid header format
    const args = ['https://example.com/sse', '--header', 'invalid-header-format']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the invalid header should be ignored and headers should be empty
    expect(result.serverUrl).toBe('https://example.com/sse')
    expect(result.headers).toEqual({})
  })

  it('Scenario: Handle --allow-http flag for non-localhost URLs', async () => {
    // Given command line arguments with HTTP URL and --allow-http flag
    const args = ['http://example.com/sse', '--allow-http']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the HTTP URL should be accepted due to --allow-http flag
    expect(result.serverUrl).toBe('http://example.com/sse')
  })

  it('Scenario: Accept an HTTP URL on the IPv6 loopback address', async () => {
    // Given an HTTP URL on ::1, which is loopback just like 127.0.0.1 and localhost
    const exitSpy = vi.spyOn(process, 'exit').mockImplementation((code?: string | number | null | undefined) => {
      throw new Error(`process.exit:${code}`)
    })

    try {
      // When parsing the command line arguments
      const result = await parseCommandLineArgs(['http://[::1]:3000/mcp'], 'test usage')

      // Then the URL should be accepted without --allow-http
      expect(result.serverUrl).toBe('http://[::1]:3000/mcp')
    } finally {
      exitSpy.mockRestore()
    }
  })

  it('Scenario: Accept HTTPS URLs without --allow-http flag', async () => {
    // Given command line arguments with HTTPS URL only
    const args = ['https://example.com/sse']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the HTTPS URL should be accepted without any additional flags
    expect(result.serverUrl).toBe('https://example.com/sse')
  })

  it('Scenario: Handle --allow-http with other arguments', async () => {
    // Given command line arguments with HTTP URL, port, --allow-http flag, and custom header
    const args = ['http://example.com/sse', '4000', '--allow-http', '--header', 'Authorization: Bearer abc123']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then all arguments should be correctly parsed including HTTP URL acceptance
    expect(result.serverUrl).toBe('http://example.com/sse')
    expect(result.callbackPort).toBe(4000)
    expect(result.headers).toEqual({ Authorization: 'Bearer abc123' })
  })

  it('Scenario: Use default transport strategy when not specified', async () => {
    // Given command line arguments with only server URL
    const args = ['https://example.com/sse']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the default transport strategy should be http-first
    expect(result.transportStrategy).toBe('http-first')
  })

  it('Scenario: Parse transport strategy sse-only', async () => {
    // Given command line arguments with --transport sse-only
    const args = ['https://example.com/sse', '--transport', 'sse-only']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the transport strategy should be set to sse-only
    expect(result.transportStrategy).toBe('sse-only')
  })

  it('Scenario: Parse transport strategy http-only', async () => {
    // Given command line arguments with --transport http-only
    const args = ['https://example.com/sse', '--transport', 'http-only']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the transport strategy should be set to http-only
    expect(result.transportStrategy).toBe('http-only')
  })

  it('Scenario: Parse transport strategy sse-first', async () => {
    // Given command line arguments with --transport sse-first
    const args = ['https://example.com/sse', '--transport', 'sse-first']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the transport strategy should be set to sse-first
    expect(result.transportStrategy).toBe('sse-first')
  })

  it('Scenario: Parse transport strategy http-first', async () => {
    // Given command line arguments with --transport http-first
    const args = ['https://example.com/sse', '--transport', 'http-first']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the transport strategy should be set to http-first
    expect(result.transportStrategy).toBe('http-first')
  })

  it('Scenario: Ignore invalid transport strategy and use default', async () => {
    // Given command line arguments with invalid transport strategy
    const args = ['https://example.com/sse', '--transport', 'invalid-strategy']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the invalid strategy should be ignored and default should be used
    expect(result.transportStrategy).toBe('http-first') // Should fallback to default
  })

  it('Scenario: Use default host when not specified', async () => {
    // Given command line arguments with only server URL
    const args = ['https://example.com/sse']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the default host should be loopback, named the way this platform listens on it:
    // Windows uses the IPv4 literal because `localhost` can resolve to ::1 first.
    expect(result.host).toBe(process.platform === 'win32' ? '127.0.0.1' : 'localhost')
  })

  it('Scenario: Default to the IPv4 loopback literal on Windows', async () => {
    // Given Windows, where `localhost` often resolves to ::1 first while the
    // callback server binds 127.0.0.1, so the redirect lands on a closed socket
    const original = Object.getOwnPropertyDescriptor(process, 'platform')!
    Object.defineProperty(process, 'platform', { value: 'win32', configurable: true })

    try {
      // When parsing without an explicit --host
      const result = await parseCommandLineArgs(['https://example.com/sse'], 'test usage')

      // Then the redirect URI names the address the listener is actually on
      expect(result.host).toBe('127.0.0.1')
    } finally {
      Object.defineProperty(process, 'platform', original)
    }
  })

  it('Scenario: An explicit --host still wins on Windows', async () => {
    const original = Object.getOwnPropertyDescriptor(process, 'platform')!
    Object.defineProperty(process, 'platform', { value: 'win32', configurable: true })

    try {
      const result = await parseCommandLineArgs(['https://example.com/sse', '--host', 'myserver.local'], 'test usage')

      expect(result.host).toBe('myserver.local')
    } finally {
      Object.defineProperty(process, 'platform', original)
    }
  })

  it('Scenario: Parse custom IP host', async () => {
    // Given command line arguments with custom IP host
    const args = ['https://example.com/sse', '--host', '127.0.0.1']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the custom IP host should be correctly set
    expect(result.host).toBe('127.0.0.1')
  })

  it('Scenario: Parse custom domain host', async () => {
    // Given command line arguments with custom domain host
    const args = ['https://example.com/sse', '--host', 'myserver.local']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the custom domain host should be correctly set
    expect(result.host).toBe('myserver.local')
  })

  it('Scenario: Handle host with multiple other arguments', async () => {
    // Given command line arguments with host, port, and transport strategy
    const args = ['https://example.com/sse', '3000', '--host', 'custom.host.com', '--transport', 'sse-only']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then all arguments should be correctly parsed including the host
    expect(result.serverUrl).toBe('https://example.com/sse')
    expect(result.callbackPort).toBe(3000)
    expect(result.host).toBe('custom.host.com')
    expect(result.transportStrategy).toBe('sse-only')
  })

  it('Scenario: The callback server stays on loopback unless --bind-host says otherwise', async () => {
    const result = await parseCommandLineArgs(['https://example.com/sse'], 'test usage')

    expect(result.bindHost).toBe('127.0.0.1')
  })

  it('Scenario: A wildcard --bind-host moves the listen address, not the host in the callback URL', async () => {
    // In a container the server listens on every interface while the browser still uses localhost
    const result = await parseCommandLineArgs(['https://example.com/sse', '9696', '--bind-host', '0.0.0.0'], 'test usage')

    expect(result.bindHost).toBe('0.0.0.0')
    expect(result.host).toBe(process.platform === 'win32' ? '127.0.0.1' : 'localhost')
    expect(result.callbackPort).toBe(9696)
  })

  it('Scenario: An IPv6 --bind-host is accepted in the bracketed form --host takes', async () => {
    // listen() cannot resolve [::1], and would only say so once a sign-in is under way
    const result = await parseCommandLineArgs(['https://example.com/sse', '--bind-host', '[::1]'], 'test usage')

    expect(result.bindHost).toBe('::1')
  })

  it('Scenario: An IPv6 --bind-host also moves the callback URL to IPv6 loopback', async () => {
    // `localhost` and 127.0.0.1 do not reach a listener bound only to ::1, so the default host
    // would advertise a redirect_uri the browser cannot deliver a code to
    const result = await parseCommandLineArgs(['https://example.com/sse', '--bind-host', '::1'], 'test usage')

    expect(result.bindHost).toBe('::1')
    expect(result.host).toBe('[::1]')
  })

  it('Scenario: The bracketed IPv6 --bind-host moves the callback URL too', async () => {
    const result = await parseCommandLineArgs(['https://example.com/sse', '--bind-host', '[::1]'], 'test usage')

    expect(result.host).toBe('[::1]')
  })

  it('Scenario: An IPv6 wildcard --bind-host keeps the default callback host', async () => {
    // Node binds :: dual-stack, so the default host reaches it. In a container the browser reaches
    // a port published on the host, e.g. -p 127.0.0.1:9696:9696, where [::1] would be refused.
    const result = await parseCommandLineArgs(['https://example.com/sse', '--bind-host', '::'], 'test usage')

    expect(result.bindHost).toBe('::')
    expect(result.host).toBe(process.platform === 'win32' ? '127.0.0.1' : 'localhost')
  })

  it('Scenario: An explicit --host still wins over an IPv6 --bind-host', async () => {
    const result = await parseCommandLineArgs(['https://example.com/sse', '--bind-host', '::1', '--host', 'localhost'], 'test usage')

    expect(result.host).toBe('localhost')
  })

  it('Scenario: A bare IPv6 --host is bracketed for the callback URL', async () => {
    // `--host ::1` without brackets would build an unparseable redirect_uri; --bind-host already
    // accepts both forms, so --host should as well
    const result = await parseCommandLineArgs(['https://example.com/sse', '--host', '::1'], 'test usage')

    expect(result.host).toBe('[::1]')
  })

  it('Scenario: The Windows default host gives way to an IPv6 --bind-host', async () => {
    const original = Object.getOwnPropertyDescriptor(process, 'platform')!
    Object.defineProperty(process, 'platform', { value: 'win32', configurable: true })

    try {
      const result = await parseCommandLineArgs(['https://example.com/sse', '--bind-host', '::1'], 'test usage')

      expect(result.host).toBe('[::1]')
    } finally {
      Object.defineProperty(process, 'platform', original)
    }
  })

  it('Scenario: An empty --bind-host keeps the callback server on loopback', async () => {
    // listen('') binds every interface, the opposite of the loopback default; whitespace is the
    // same configuration mistake
    const empty = await parseCommandLineArgs(['https://example.com/sse', '--bind-host', ''], 'test usage')
    const blank = await parseCommandLineArgs(['https://example.com/sse', '--bind-host', '   '], 'test usage')

    expect(empty.bindHost).toBe('127.0.0.1')
    expect(blank.bindHost).toBe('127.0.0.1')
  })

  it('Scenario: Return empty ignored tools array when none specified', async () => {
    // Given command line arguments without --ignore-tool flags
    const args = ['https://example.com/sse']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the ignored tools array should be empty
    expect(result.ignoredTools).toEqual([])
  })

  it('Scenario: Parse single ignored tool', async () => {
    // Given command line arguments with one --ignore-tool flag
    const args = ['https://example.com/sse', '--ignore-tool', 'foo']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the ignored tools array should contain the specified tool
    expect(result.serverUrl).toBe('https://example.com/sse')
    expect(result.ignoredTools).toEqual(['foo'])
  })

  it('Scenario: Parse multiple ignored tools', async () => {
    // Given command line arguments with multiple --ignore-tool flags
    const args = ['https://example.com/sse', '--ignore-tool', 'foo', '--ignore-tool', 'bar', '--ignore-tool', 'baz']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the ignored tools array should contain all specified tools
    expect(result.serverUrl).toBe('https://example.com/sse')
    expect(result.ignoredTools).toEqual(['foo', 'bar', 'baz'])
  })

  it('Scenario: Handle ignored tools with other arguments', async () => {
    // Given command line arguments with ignored tools mixed with other arguments
    const args = [
      'https://example.com/sse',
      '4000',
      '--ignore-tool',
      'tool1',
      '--host',
      'localhost',
      '--ignore-tool',
      'tool2',
      '--transport',
      'sse-only',
    ]
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then all arguments should be correctly parsed including ignored tools
    expect(result.serverUrl).toBe('https://example.com/sse')
    expect(result.callbackPort).toBe(4000)
    expect(result.host).toBe('localhost')
    expect(result.transportStrategy).toBe('sse-only')
    expect(result.ignoredTools).toEqual(['tool1', 'tool2'])
  })

  it('Scenario: Use default auth timeout when not specified', async () => {
    // Given command line arguments without --auth-timeout flag
    const args = ['https://example.com/sse']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the default auth timeout should be 30000ms
    expect(result.authTimeoutMs).toBe(30000)
  })

  it('Scenario: Parse valid auth timeout in seconds and convert to milliseconds', async () => {
    // Given command line arguments with valid --auth-timeout
    const args = ['https://example.com/sse', '--auth-timeout', '60']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the timeout should be converted to milliseconds
    expect(result.authTimeoutMs).toBe(60000)
  })

  it('Scenario: Use default timeout when invalid auth timeout value is provided', async () => {
    // Given command line arguments with invalid --auth-timeout value
    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    const args = ['https://example.com/sse', '--auth-timeout', 'invalid']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the default timeout should be used and warning logged
    expect(result.authTimeoutMs).toBe(30000)
    expect(consoleSpy).toHaveBeenCalledWith(
      expect.stringContaining('Warning: Ignoring invalid auth timeout value: invalid. Must be a positive number.'),
    )

    consoleSpy.mockRestore()
  })

  it('Scenario: Use default timeout when negative auth timeout value is provided', async () => {
    // Given command line arguments with negative --auth-timeout value
    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    const args = ['https://example.com/sse', '--auth-timeout', '-30']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the default timeout should be used and warning logged
    expect(result.authTimeoutMs).toBe(30000)
    expect(consoleSpy).toHaveBeenCalledWith(
      expect.stringContaining('Warning: Ignoring invalid auth timeout value: -30. Must be a positive number.'),
    )

    consoleSpy.mockRestore()
  })

  it('Scenario: Use default timeout when zero auth timeout value is provided', async () => {
    // Given command line arguments with zero --auth-timeout value
    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    const args = ['https://example.com/sse', '--auth-timeout', '0']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the default timeout should be used and warning logged
    expect(result.authTimeoutMs).toBe(30000)
    expect(consoleSpy).toHaveBeenCalledWith(
      expect.stringContaining('Warning: Ignoring invalid auth timeout value: 0. Must be a positive number.'),
    )

    consoleSpy.mockRestore()
  })

  it('Scenario: Log when using custom auth timeout', async () => {
    // Given command line arguments with custom --auth-timeout value
    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    const args = ['https://example.com/sse', '--auth-timeout', '45']
    const usage = 'test usage'

    // When parsing the command line arguments
    const result = await parseCommandLineArgs(args, usage)

    // Then the custom timeout should be used and logged
    expect(result.authTimeoutMs).toBe(45000)
    expect(consoleSpy).toHaveBeenCalledWith(expect.stringContaining('Using auth callback timeout: 45 seconds'))

    consoleSpy.mockRestore()
  })

  describe('Startup logging', () => {
    let configDir: string

    beforeEach(() => {
      vi.resetModules()
      configDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-remote-logging-'))
      vi.stubEnv('MCP_REMOTE_CONFIG_DIR', configDir)
      vi.stubGlobal('currentServerUrlHash', undefined)
    })

    afterEach(() => {
      vi.restoreAllMocks()
      vi.doUnmock('./header-command')
      vi.resetModules()
      vi.unstubAllGlobals()
      vi.unstubAllEnvs()
      fs.rmSync(configDir, { recursive: true, force: true })
    })

    const startupArgs = () => {
      const headerFile = path.join(configDir, 'headers.txt')
      const instructionsFile = path.join(configDir, 'instructions.md')
      fs.writeFileSync(headerFile, 'bad line\nX-Tenant: acme\n')
      fs.writeFileSync(instructionsFile, 'Local guidance\n')
      return ['https://example.com/sse', '--header', 'bad argument', '--header-file', headerFile, '--instructions-file', instructionsFile]
    }

    it('Scenario: Suppresses LOG when using --silent', async () => {
      const { parseCommandLineArgs: parseArgs } = await import('./utils')
      const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {})

      const result = await parseArgs(['https://example.com/sse', '--auth-timeout', '45', '--silent'], 'test usage')

      expect(result.authTimeoutMs).toBe(45000)
      expect(consoleSpy).not.toHaveBeenCalled()
    })

    it('Scenario: Suppresses header and instructions logs when using --silent', async () => {
      const { parseCommandLineArgs: parseArgs } = await import('./utils')
      const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {})

      await parseArgs([...startupArgs(), '--silent'], 'test usage')

      expect(consoleSpy).not.toHaveBeenCalled()
    })

    it('Scenario: Still logs why an unreadable file stops the start when using --silent', async () => {
      const missing = path.join(configDir, 'missing')
      for (const option of ['--header-file', '--instructions-file']) {
        vi.resetModules()
        const { log, parseCommandLineArgs: parseArgs } = await import('./utils')
        const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {})

        await expect(parseArgs(['https://example.com/sse', option, missing, '--silent'], 'test usage')).rejects.toThrow(missing)
        log('Fatal error:')

        expect(consoleSpy).toHaveBeenCalledWith(expect.stringContaining('Fatal error:'))
        consoleSpy.mockRestore()
      }
    })

    it('Scenario: Keeps early startup logs in order when using --debug and --silent', async () => {
      const { parseCommandLineArgs: parseArgs } = await import('./utils')
      const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {})

      await parseArgs([...startupArgs(), '--debug', '--silent'], 'test usage')

      const messages = [
        'Debug mode enabled',
        'Silent mode enabled',
        'Warning: ignoring a --header argument',
        'Warning: ignoring line 1 of ',
        'Loaded 1 header(s) from ',
        'Loaded instructions from ',
        'Using custom headers: X-Tenant',
        'Starting mcp-remote',
      ].map((message) => expect.stringContaining(message))
      const stderr = consoleSpy.mock.calls.map((args) => args.join(' '))
      const debugPath = path.join(getConfigDir(), `${global.currentServerUrlHash}_debug.log`)
      const debugLog = fs.readFileSync(debugPath, 'utf8')

      expect(stderr.join('\n')).not.toContain('DEBUG LOG ERROR')
      expect(stderr.slice(0, messages.length)).toEqual(messages)
      expect(debugLog.split('\n').slice(0, messages.length)).toEqual(messages)
    })

    it('Scenario: Keeps the stderr of --header-command in the debug log file only', async () => {
      const { parseCommandLineArgs: parseArgs } = await import('./utils')
      const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
      const script = path.join(configDir, 'headers.cjs')
      fs.writeFileSync(script, "console.error('token trace'); console.log('X-Tenant: acme')")

      await parseArgs(['https://example.com/sse', '--debug', '--header-command', `"${process.execPath}" "${script}"`], 'test usage')

      const debugPath = path.join(getConfigDir(), `${global.currentServerUrlHash}_debug.log`)
      expect(fs.readFileSync(debugPath, 'utf8')).toContain('token trace')
      expect(JSON.stringify(consoleSpy.mock.calls)).not.toContain('token trace')
    })

    it('Scenario: Keeps the stderr of a --header-command that stops the start in the debug log file', async () => {
      const { parseCommandLineArgs: parseArgs } = await import('./utils')
      const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
      const script = path.join(configDir, 'headers.cjs')
      fs.writeFileSync(script, "console.error('permission denied'); process.exitCode = 3")

      await expect(
        parseArgs(['https://example.com/sse', '--debug', '--header-command', `"${process.execPath}" "${script}"`], 'test usage'),
      ).rejects.toThrow('--header-command exited with code 3')

      const debugPath = path.join(getConfigDir(), `${global.currentServerUrlHash}_debug.log`)
      expect(fs.readFileSync(debugPath, 'utf8')).toContain('permission denied')
      expect(JSON.stringify(consoleSpy.mock.calls)).not.toContain('permission denied')
    })

    it('Scenario: Treats --silent as a value for --header-command and --header', async () => {
      const startHeaderCommand = vi.fn(async () => ({ headers: () => ({ 'X-Tenant': 'acme' }) }))
      vi.doMock('./header-command', async (importOriginal) => ({
        ...(await importOriginal<typeof import('./header-command')>()),
        startHeaderCommand,
      }))
      const { parseCommandLineArgs: parseArgs } = await import('./utils')
      const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {})

      await parseArgs(['https://example.com/sse', '--header-command', '--silent', '--header', '--silent'], 'test usage')

      expect(startHeaderCommand).toHaveBeenCalledWith('--silent', expect.any(Object))
      expect(consoleSpy).toHaveBeenCalledWith(expect.stringContaining('Warning: ignoring a --header argument'))
      expect(consoleSpy).toHaveBeenCalledWith(expect.stringContaining('Using headers from --header-command: X-Tenant'))
    })
  })
})

/**
 * A minimal MCP endpoint that records the standard request headers it is sent.
 *
 * Only enough of the protocol is implemented to get a client through `initialize`
 * and a single `tools/call`.
 */
function createHeaderRecordingServer() {
  const seen: Array<{ method: string; mcpMethod?: string; mcpName?: string }> = []

  const first = (value: string | string[] | undefined) => (Array.isArray(value) ? value[0] : value)

  const server = createServer((request, response) => {
    if (request.method !== 'POST') {
      response.writeHead(405)
      response.end()
      return
    }

    let body = ''
    request.setEncoding('utf8')
    request.on('data', (chunk: string) => {
      body += chunk
    })
    request.on('end', () => {
      const message = JSON.parse(body) as { id?: string | number; method: string; params?: { name?: string } }
      seen.push({
        method: message.method,
        mcpMethod: first(request.headers['mcp-method']),
        mcpName: first(request.headers['mcp-name']),
      })

      // Notifications get an empty 202, per the Streamable HTTP transport.
      if (message.id === undefined) {
        response.writeHead(202)
        response.end()
        return
      }

      const result =
        message.method === 'initialize'
          ? {
              protocolVersion: '2025-03-26',
              capabilities: { tools: {} },
              serverInfo: { name: 'test-server', version: '1.0.0' },
            }
          : { content: [{ type: 'text', text: 'ok' }] }

      response.writeHead(200, { 'content-type': 'application/json' })
      response.end(JSON.stringify({ jsonrpc: '2.0', id: message.id, result }))
    })
  })

  return {
    seen,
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
      await new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())))
    },
  }
}

const noAuth = async () => {
  throw new Error('the test server should not request OAuth')
}

describe('Feature: Method-aware MCP HTTP gateways', () => {
  it('Scenario: The JSON-RPC method is mirrored into Mcp-Method', async () => {
    // Given a server that records the headers it receives
    const gateway = createHeaderRecordingServer()
    const url = await gateway.start()

    try {
      // When a client connects and sends a further message
      const client = new Client({ name: 'test-client', version: '1.0.0' }, { capabilities: {} })
      const transport = await connectToRemoteServer(client, url, undefined as unknown as OAuthClientProvider, {}, noAuth, 'http-only')

      await transport.send({ jsonrpc: '2.0', method: 'server/discover', params: {} })

      // Then every POST carries the method it is actually sending
      expect(gateway.seen[0]).toMatchObject({ method: 'initialize', mcpMethod: 'initialize' })
      expect(gateway.seen).toContainEqual(expect.objectContaining({ method: 'server/discover', mcpMethod: 'server/discover' }))
      await transport.close()
    } finally {
      await gateway.stop()
    }
  })

  it('Scenario: tools/call also carries the tool name in Mcp-Name', async () => {
    // Given a server that records the headers it receives
    const gateway = createHeaderRecordingServer()
    const url = await gateway.start()

    try {
      // When the client calls a tool
      const client = new Client({ name: 'test-client', version: '1.0.0' }, { capabilities: {} })
      const transport = await connectToRemoteServer(client, url, undefined as unknown as OAuthClientProvider, {}, noAuth, 'http-only')
      await client.callTool({ name: 'get_weather', arguments: { location: 'Seattle, WA' } })

      // Then the call is routable on both headers without parsing the body.
      // Sending Mcp-Method alone here would itself be a -32020 HeaderMismatch.
      expect(gateway.seen).toContainEqual({ method: 'tools/call', mcpMethod: 'tools/call', mcpName: 'get_weather' })

      // And a method that has no Mcp-Name source does not invent one
      expect(gateway.seen[0]).toEqual({ method: 'initialize', mcpMethod: 'initialize', mcpName: undefined })
      await transport.close()
    } finally {
      await gateway.stop()
    }
  })

  it('Scenario: resources/read sources Mcp-Name from params.uri', async () => {
    // Given a server that records the headers it receives
    const gateway = createHeaderRecordingServer()
    const url = await gateway.start()

    try {
      const client = new Client({ name: 'test-client', version: '1.0.0' }, { capabilities: {} })
      const transport = await connectToRemoteServer(client, url, undefined as unknown as OAuthClientProvider, {}, noAuth, 'http-only')

      // When a resources/read and a prompts/get go out
      await transport.send({ jsonrpc: '2.0', method: 'resources/read', params: { uri: 'file:///app/config.json' } })
      await transport.send({ jsonrpc: '2.0', method: 'prompts/get', params: { name: 'summarize' } })
      // A URI RFC 9110 cannot carry verbatim has to survive the trip encoded
      await transport.send({ jsonrpc: '2.0', method: 'resources/read', params: { uri: 'file:///projects/世界.json' } })

      // Then each takes its name from the field SEP-2243 assigns it
      expect(gateway.seen).toContainEqual({
        method: 'resources/read',
        mcpMethod: 'resources/read',
        mcpName: 'file:///app/config.json',
      })
      expect(gateway.seen).toContainEqual({ method: 'prompts/get', mcpMethod: 'prompts/get', mcpName: 'summarize' })
      expect(gateway.seen).toContainEqual({
        method: 'resources/read',
        mcpMethod: 'resources/read',
        mcpName: encodeMcpHeaderValue('file:///projects/世界.json'),
      })
      await transport.close()
    } finally {
      await gateway.stop()
    }
  })

  it('Scenario: An explicitly passed header is not overwritten', async () => {
    // Given a server that records the headers it receives
    const gateway = createHeaderRecordingServer()
    const url = await gateway.start()

    try {
      // When the user pins Mcp-Method themselves via --header
      const client = new Client({ name: 'test-client', version: '1.0.0' }, { capabilities: {} })
      const transport = await connectToRemoteServer(
        client,
        url,
        undefined as unknown as OAuthClientProvider,
        { 'Mcp-Method': 'pinned-by-user' },
        noAuth,
        'http-only',
      )

      // Then their value survives
      expect(gateway.seen[0]).toMatchObject({ method: 'initialize', mcpMethod: 'pinned-by-user' })
      await transport.close()
    } finally {
      await gateway.stop()
    }
  })

  it('Scenario: The http-first probe carries the headers too', async () => {
    // Given a server that records the headers it receives
    const gateway = createHeaderRecordingServer()
    const url = await gateway.start()

    try {
      // When connecting in proxy mode (client=null), where a one-off probe transport
      // sends the first initialize
      const transport = await connectToRemoteServer(null, url, undefined as unknown as OAuthClientProvider, {}, noAuth, 'http-first')

      // Then the probe - the very request a method-aware gateway routes on - is labelled
      expect(gateway.seen[0]).toMatchObject({ method: 'initialize', mcpMethod: 'initialize' })
      await transport.close()
    } finally {
      await gateway.stop()
    }
  })
})

/**
 * A server standing in for one behind a sticky load balancer: it plants a routing cookie on the
 * first response and records what every later request sends back.
 */
function createStickyServer() {
  const cookiesSeen: Array<string | undefined> = []
  let responses = 0

  const server = createServer((request, response) => {
    let body = ''
    request.setEncoding('utf8')
    request.on('data', (chunk: string) => {
      body += chunk
    })
    request.on('end', () => {
      cookiesSeen.push(request.headers.cookie)

      const headers: Record<string, string | string[]> = { 'content-type': 'application/json' }
      if (++responses === 1) {
        headers['set-cookie'] = ['AWSALB=node-1; Path=/', 'AWSALBCORS=node-1; Path=/; SameSite=None']
      }

      // Closing the transport sends a bodyless DELETE to end the session, and it carries a
      // cookie like everything else - there is just nothing to answer.
      const message = body ? (JSON.parse(body) as { id?: string | number; method: string }) : undefined
      if (!message || message.id === undefined) {
        response.writeHead(202, headers)
        response.end()
        return
      }

      response.writeHead(200, headers)
      response.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: message.id,
          result:
            message.method === 'initialize'
              ? { protocolVersion: '2025-03-26', capabilities: {}, serverInfo: { name: 'sticky', version: '1.0.0' } }
              : {},
        }),
      )
    })
  })

  return {
    cookiesSeen,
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

describe('Feature: Load balancer session stickiness', () => {
  it('Scenario: A cookie the server sets is sent back on every later request', async () => {
    // Given a server behind a balancer that pins this client to one node
    const sticky = createStickyServer()
    const url = await sticky.start()

    try {
      const client = new Client({ name: 'test-client', version: '1.0.0' }, { capabilities: {} })
      const transport = await connectToRemoteServer(client, url, undefined as unknown as OAuthClientProvider, {}, noAuth, 'http-only')
      await transport.send({ jsonrpc: '2.0', method: 'server/discover', id: 2, params: {} })

      // Then the first request could not have carried one, and everything after it does -
      // without which each request lands on whichever node the balancer feels like, and the
      // session is on none of them (issue #168)
      expect(sticky.cookiesSeen[0]).toBeUndefined()
      expect(sticky.cookiesSeen.length).toBeGreaterThan(1)
      for (const cookie of sticky.cookiesSeen.slice(1)) {
        expect(cookie).toBe('AWSALB=node-1; AWSALBCORS=node-1')
      }

      await transport.close()
    } finally {
      await sticky.stop()
    }
  }, 15_000)

  it('Scenario: A header the user pinned is not overwritten by the jar', async () => {
    // Given someone sending their own Cookie via --header
    const sticky = createStickyServer()
    const url = await sticky.start()

    try {
      const client = new Client({ name: 'test-client', version: '1.0.0' }, { capabilities: {} })
      const transport = await connectToRemoteServer(
        client,
        url,
        undefined as unknown as OAuthClientProvider,
        { Cookie: 'pinned=by-the-user' },
        noAuth,
        'http-only',
      )
      await transport.send({ jsonrpc: '2.0', method: 'server/discover', id: 2, params: {} })

      // Then theirs is what the server sees, throughout
      for (const cookie of sticky.cookiesSeen) {
        expect(cookie).toBe('pinned=by-the-user')
      }

      await transport.close()
    } finally {
      await sticky.stop()
    }
  }, 15_000)
})

/**
 * A minimal MCP SSE server: it hands every stream it serves a POST endpoint carrying a session id
 * of its own, which is what the Python SDK does and what makes a reconnect lose the lifecycle.
 * The test drops the stream to make the client's EventSource come back for another.
 */
function createSseServer() {
  let streamsServed = 0
  let openStream: ServerResponse | undefined

  const postCookies: Array<string | undefined> = []

  const server = createServer((request, response) => {
    if (!request.url?.startsWith('/sse')) {
      postCookies.push(request.headers.cookie)
      response.writeHead(202)
      response.end()
      return
    }

    streamsServed += 1
    response.writeHead(200, {
      'content-type': 'text/event-stream',
      'cache-control': 'no-cache',
      connection: 'keep-alive',
      // A balancer plants its cookie on the stream; the POSTs have to carry it back
      'set-cookie': `AWSALB=node-${streamsServed}; Path=/`,
    })
    // Without this the EventSource waits out its own default before trying again
    response.write('retry: 10\n\n')
    response.write(`event: endpoint\ndata: /messages/?session_id=${streamsServed}\n\n`)
    openStream = response
  })

  return {
    postCookies,
    get streamsServed() {
      return streamsServed
    },
    dropStream() {
      openStream?.end()
    },
    async start() {
      await new Promise<void>((resolve, reject) => {
        server.once('error', reject)
        server.listen(0, '127.0.0.1', resolve)
      })
      const address = server.address()
      if (!address || typeof address === 'string') throw new Error('test server did not expose a port')
      return `http://127.0.0.1:${address.port}/sse`
    },
    async stop() {
      server.closeAllConnections()
      await new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())))
    },
  }
}

describe('Feature: Noticing an SSE stream come back', () => {
  it('Scenario: A stream that drops and reconnects is reported to the proxy', async () => {
    // Given a connected SSE transport
    const sse = createSseServer()
    const url = await sse.start()
    let transport: Transport | undefined

    try {
      transport = await connectToRemoteServer(null, url, undefined as unknown as OAuthClientProvider, {}, noAuth, 'sse-only')
      const reconnected = vi.fn()
      ;(transport as any).onStreamReconnect = reconnected

      // When the server drops the stream and the EventSource opens another
      sse.dropStream()

      // Then it is reported. The SDK raises no event for this, so it is inferred from the
      // stream being opened a second time - which is the whole basis of the recovery in
      // mcpProxy, and the reason issue #269 went unnoticed at this layer.
      await vi.waitFor(() => expect(reconnected).toHaveBeenCalled(), { timeout: 5_000 })
      expect(sse.streamsServed).toBeGreaterThan(1)
    } finally {
      await transport?.close()
      await sse.stop()
    }
  }, 15_000)

  it('Scenario: A cookie set on the stream rides the POSTs that follow it', async () => {
    // Given a balancer that pins the stream to a node, while the POSTs go out separately
    const sse = createSseServer()
    const url = await sse.start()
    let transport: Transport | undefined

    try {
      transport = await connectToRemoteServer(null, url, undefined as unknown as OAuthClientProvider, {}, noAuth, 'sse-only')
      await transport.send({ jsonrpc: '2.0', method: 'notifications/initialized' })

      // Then the POST reaches the node holding the session, rather than whichever one the
      // balancer picks next (issue #168)
      expect(sse.postCookies).toEqual(['AWSALB=node-1'])
    } finally {
      await transport?.close()
      await sse.stop()
    }
  }, 15_000)

  it('Scenario: The first connection is not a reconnection', async () => {
    const sse = createSseServer()
    const url = await sse.start()
    let transport: Transport | undefined

    try {
      const reconnected = vi.fn()
      transport = await connectToRemoteServer(null, url, undefined as unknown as OAuthClientProvider, {}, noAuth, 'sse-only')
      ;(transport as any).onStreamReconnect = reconnected

      // Then nothing is announced for the stream we asked for ourselves
      await sleep(100)
      expect(reconnected).not.toHaveBeenCalled()
      expect(sse.streamsServed).toBe(1)
    } finally {
      await transport?.close()
      await sse.stop()
    }
  }, 15_000)
})

describe('Feature: Encoding MCP header values', () => {
  it('Scenario: Plain ASCII values are sent as-is', () => {
    expect(encodeMcpHeaderValue('get_weather')).toBe('get_weather')
    expect(encodeMcpHeaderValue('file:///projects/myapp/config.json')).toBe('file:///projects/myapp/config.json')
  })

  it('Scenario: Values RFC 9110 cannot carry are Base64 encoded', () => {
    // Non-ASCII
    expect(encodeMcpHeaderValue('Hello, 世界')).toBe('=?base64?SGVsbG8sIOS4lueVjA==?=')
    // Leading/trailing whitespace
    expect(encodeMcpHeaderValue(' padded ')).toBe('=?base64?IHBhZGRlZCA=?=')
    // Embedded newline - the header-injection case
    expect(encodeMcpHeaderValue('line1\nline2')).toBe('=?base64?bGluZTEKbGluZTI=?=')
  })

  it('Scenario: A literal that looks like the sentinel is itself encoded', () => {
    // Otherwise a server would decode a value that was never encoded
    expect(encodeMcpHeaderValue('=?base64?literal?=')).toBe('=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?=')
  })

  it('Scenario: Encoded values round-trip back to the body value', () => {
    for (const original of ['Hello, 世界', ' padded ', 'line1\nline2', '=?base64?literal?=']) {
      const encoded = encodeMcpHeaderValue(original)
      const decoded = Buffer.from(encoded.slice('=?base64?'.length, -'?='.length), 'base64').toString('utf8')
      expect(decoded).toBe(original)
    }
  })
})

describe('Feature: Tool Filtering with Ignore Patterns', () => {
  it('Scenario: Single wildcard pattern ignores matching tools', () => {
    // Given ignore patterns with create* wildcard
    const ignorePatterns = ['create*']

    // When checking if createTask should be included
    const result1 = shouldIncludeTool(ignorePatterns, 'createTask')
    // Then it should be excluded (return false)
    expect(result1).toBe(false)

    // When checking if getTask should be included
    const result2 = shouldIncludeTool(ignorePatterns, 'getTask')
    // Then it should be included (return true)
    expect(result2).toBe(true)
  })

  it('Scenario: Multiple wildcard patterns ignore matching tools', () => {
    // Given ignore patterns with create* and put* wildcards
    const ignorePatterns = ['create*', 'put*']

    // When checking if createTask should be included
    const result1 = shouldIncludeTool(ignorePatterns, 'createTask')
    // Then it should be excluded (return false)
    expect(result1).toBe(false)

    // When checking if infoTask should be included
    const result2 = shouldIncludeTool(ignorePatterns, 'infoTask')
    // Then it should be included (return true)
    expect(result2).toBe(true)
  })

  it('Scenario: Suffix wildcard pattern ignores matching tools', () => {
    // Given ignore patterns with *account suffix wildcard
    const ignorePatterns = ['*account']

    // When checking various account-related tools
    const result1 = shouldIncludeTool(ignorePatterns, 'getAccount')
    const result2 = shouldIncludeTool(ignorePatterns, 'putAccount')
    const result3 = shouldIncludeTool(ignorePatterns, 'account')

    // Then all should be excluded (return false)
    expect(result1).toBe(false)
    expect(result2).toBe(false)
    expect(result3).toBe(false)
  })

  it('Scenario: Empty ignore patterns include all tools', () => {
    // Given empty ignore patterns
    const ignorePatterns: string[] = []

    // When checking any tool
    const result = shouldIncludeTool(ignorePatterns, 'anyTool')

    // Then it should be included (return true)
    expect(result).toBe(true)
  })

  it('Scenario: Non-matching patterns include tools', () => {
    // Given ignore patterns that don't match the tool
    const ignorePatterns = ['delete*', 'remove*']

    // When checking a tool that doesn't match any pattern
    const result = shouldIncludeTool(ignorePatterns, 'createTask')

    // Then it should be included (return true)
    expect(result).toBe(true)
  })

  it('Scenario: Exact match without wildcards', () => {
    // Given ignore patterns with exact tool names
    const ignorePatterns = ['exactTool', 'anotherTool']

    // When checking the exact tool name
    const result1 = shouldIncludeTool(ignorePatterns, 'exactTool')
    // Then it should be excluded (return false)
    expect(result1).toBe(false)

    // When checking a different tool name
    const result2 = shouldIncludeTool(ignorePatterns, 'differentTool')
    // Then it should be included (return true)
    expect(result2).toBe(true)
  })
})

describe('Feature: MCP Proxy', () => {
  const mockTransport = () =>
    ({
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    }) as unknown as Transport

  it('Scenario: Proxy initialize message from client to server', async () => {
    // Given mock transports for client and server
    const mockTransportToClient = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    const mockTransportToServer = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    // When setting up the proxy
    mcpProxy({
      transportToClient: mockTransportToClient,
      transportToServer: mockTransportToServer,
      ignoredTools: [],
    })

    // And when client sends an initialize message
    const initializeMessage = {
      jsonrpc: '2.0' as const,
      method: 'initialize',
      id: '1',
      params: {
        clientInfo: {
          name: 'Test Client',
          version: '1.0.0',
        },
      },
    }

    // Simulate client sending a message by calling the message handler directly
    if (mockTransportToClient.onmessage) {
      mockTransportToClient.onmessage(initializeMessage)
    }

    // Then the message should be forwarded to the server
    expect(mockTransportToServer.send).toHaveBeenCalledWith(
      expect.objectContaining({
        jsonrpc: '2.0',
        method: 'initialize',
        id: '1',
        params: expect.objectContaining({
          clientInfo: expect.objectContaining({
            name: expect.stringContaining('Test Client'),
            version: '1.0.0',
          }),
        }),
      }),
      // Watching the stream that will carry the answer, so it can fail the request if that ends first
      expect.objectContaining({ onRequestStreamEnd: expect.any(Function) }),
    )
  })

  it('Scenario: Negotiated protocol version is set on the remote transport', async () => {
    // Given mock transports where the remote one records the negotiated version
    const mockTransportToClient = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    const setProtocolVersion = vi.fn()
    const mockTransportToServer = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      setProtocolVersion,
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    mcpProxy({
      transportToClient: mockTransportToClient,
      transportToServer: mockTransportToServer,
      ignoredTools: [],
    })

    // When the client initializes and the server answers with a protocol version
    mockTransportToClient.onmessage?.({
      jsonrpc: '2.0' as const,
      method: 'initialize',
      id: '1',
      params: { clientInfo: { name: 'Test Client', version: '1.0.0' } },
    } as any)

    mockTransportToServer.onmessage?.({
      jsonrpc: '2.0' as const,
      id: '1',
      result: { protocolVersion: '2025-11-25', capabilities: {}, serverInfo: { name: 'Test Server', version: '1.0.0' } },
    } as any)

    // Then the remote transport is told which version was negotiated, so later
    // requests carry the MCP-Protocol-Version header
    expect(setProtocolVersion).toHaveBeenCalledWith('2025-11-25')
  })

  it('Scenario: A later response carrying a protocolVersion does not change the negotiated version', async () => {
    // Given a proxy that has already completed the initialize handshake
    const mockTransportToClient = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    const setProtocolVersion = vi.fn()
    const mockTransportToServer = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      setProtocolVersion,
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    mcpProxy({
      transportToClient: mockTransportToClient,
      transportToServer: mockTransportToServer,
      ignoredTools: [],
    })

    mockTransportToClient.onmessage?.({
      jsonrpc: '2.0' as const,
      method: 'initialize',
      id: '1',
      params: { clientInfo: { name: 'Test Client', version: '1.0.0' } },
    } as any)
    mockTransportToServer.onmessage?.({
      jsonrpc: '2.0' as const,
      id: '1',
      result: { protocolVersion: '2025-11-25' },
    } as any)
    setProtocolVersion.mockClear()

    // When an unrelated tool result happens to carry a protocolVersion field
    mockTransportToServer.onmessage?.({
      jsonrpc: '2.0' as const,
      id: '2',
      result: { protocolVersion: 'not-a-negotiated-version' },
    } as any)

    // Then it is ignored
    expect(setProtocolVersion).not.toHaveBeenCalled()
  })

  it('Scenario: Proxy server response back to client', async () => {
    // Given mock transports for client and server
    const mockTransportToClient = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    const mockTransportToServer = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    // When setting up the proxy
    mcpProxy({
      transportToClient: mockTransportToClient,
      transportToServer: mockTransportToServer,
      ignoredTools: [],
    })

    // First simulate client sending a request (so there's a pending request)
    const clientRequest = {
      jsonrpc: '2.0' as const,
      method: 'initialize',
      id: '1',
      params: {
        clientInfo: {
          name: 'Test Client',
          version: '1.0.0',
        },
      },
    }

    if (mockTransportToClient.onmessage) {
      mockTransportToClient.onmessage(clientRequest)
    }

    // Clear the previous call
    vi.clearAllMocks()

    // Now simulate server sending a response message
    const serverResponse = {
      jsonrpc: '2.0' as const,
      id: '1',
      result: {
        capabilities: {
          tools: {
            listChanged: true,
          },
        },
        serverInfo: {
          name: 'Atlassian MCP',
          version: '1.0.0',
        },
      },
    }

    // Simulate server sending a response by calling the message handler directly
    if (mockTransportToServer.onmessage) {
      mockTransportToServer.onmessage(serverResponse)
    }

    // Then the response should be forwarded to the client
    expect(mockTransportToClient.send).toHaveBeenCalledWith(
      expect.objectContaining({
        jsonrpc: '2.0',
        id: '1',
        result: {
          capabilities: {
            tools: {
              listChanged: true,
            },
          },
          serverInfo: {
            name: 'Atlassian MCP',
            version: '1.0.0',
          },
        },
      }),
    )
  })

  it('Scenario: Close server transport when client transport closes', async () => {
    // Given mock transports for client and server
    const mockTransportToClient = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    const mockTransportToServer = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    // When setting up the proxy
    mcpProxy({
      transportToClient: mockTransportToClient,
      transportToServer: mockTransportToServer,
      ignoredTools: [],
    })

    // And when client transport closes
    if (mockTransportToClient.onclose) {
      mockTransportToClient.onclose()
    }

    // Then server transport should also be closed
    expect(mockTransportToServer.close).toHaveBeenCalled()
  })

  it('Scenario: Close client transport when server transport closes', async () => {
    // Given mock transports for client and server
    const mockTransportToClient = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    const mockTransportToServer = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    // When setting up the proxy
    mcpProxy({
      transportToClient: mockTransportToClient,
      transportToServer: mockTransportToServer,
      ignoredTools: [],
    })

    // And when server transport closes
    if (mockTransportToServer.onclose) {
      mockTransportToServer.onclose()
    }

    // Then client transport should also be closed
    expect(mockTransportToClient.close).toHaveBeenCalled()
  })

  it('Scenario: Filter tools in tools/list response when ignoredTools is configured', async () => {
    // Given mock transports for client and server
    const mockTransportToClient = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    const mockTransportToServer = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    // When setting up the proxy with ignored tools
    mcpProxy({
      transportToClient: mockTransportToClient,
      transportToServer: mockTransportToServer,
      ignoredTools: ['delete*', 'remove*'],
    })

    // First simulate client sending a tools/list request
    const toolsListRequest = {
      jsonrpc: '2.0' as const,
      method: 'tools/list',
      id: '2',
      params: {},
    }

    if (mockTransportToClient.onmessage) {
      mockTransportToClient.onmessage(toolsListRequest)
    }

    // Clear the previous call
    vi.clearAllMocks()

    // Now simulate server sending a tools/list response with various tools
    const serverToolsResponse = {
      jsonrpc: '2.0' as const,
      id: '2',
      result: {
        tools: [
          { name: 'createTask', description: 'Create a new task' },
          { name: 'deleteTask', description: 'Delete a task' },
          { name: 'updateTask', description: 'Update a task' },
          { name: 'removeUser', description: 'Remove a user' },
          { name: 'listTasks', description: 'List all tasks' },
        ],
      },
    }

    // Simulate server sending a response
    if (mockTransportToServer.onmessage) {
      mockTransportToServer.onmessage(serverToolsResponse)
    }

    // Then the response should be forwarded to the client with filtered tools
    expect(mockTransportToClient.send).toHaveBeenCalledWith(
      expect.objectContaining({
        jsonrpc: '2.0',
        id: '2',
        result: {
          tools: [
            { name: 'createTask', description: 'Create a new task' },
            { name: 'updateTask', description: 'Update a task' },
            { name: 'listTasks', description: 'List all tasks' },
          ],
        },
      }),
    )
  })

  it('Scenario: Forward an error response to tools/list instead of dropping it', async () => {
    // Given a proxy between mock transports
    const mockTransportToClient = mockTransport()
    const mockTransportToServer = mockTransport()

    mcpProxy({
      transportToClient: mockTransportToClient,
      transportToServer: mockTransportToServer,
      ignoredTools: ['delete*'],
    })

    // And a tools/list request from the client
    mockTransportToClient.onmessage!({ jsonrpc: '2.0', id: 2, method: 'tools/list' } as any)

    // When the server answers it with a JSON-RPC error rather than a result
    mockTransportToServer.onmessage!({
      jsonrpc: '2.0',
      id: 2,
      error: { code: -32600, message: 'Session not initialized' },
    } as any)

    // Then the error reaches the client, rather than the request going unanswered
    expect(mockTransportToClient.send).toHaveBeenCalledWith(
      expect.objectContaining({
        id: 2,
        error: { code: -32600, message: 'Session not initialized' },
      }),
    )
  })

  it('Scenario: Forward a tools/list result that carries no tools', async () => {
    // Given a proxy between mock transports
    const mockTransportToClient = mockTransport()
    const mockTransportToServer = mockTransport()

    mcpProxy({
      transportToClient: mockTransportToClient,
      transportToServer: mockTransportToServer,
      ignoredTools: ['delete*'],
    })

    // And a tools/list request from the client
    mockTransportToClient.onmessage!({ jsonrpc: '2.0', id: 3, method: 'tools/list' } as any)

    // When the server answers with a result that omits the tools array
    mockTransportToServer.onmessage!({ jsonrpc: '2.0', id: 3, result: {} } as any)

    // Then the result is forwarded untouched
    expect(mockTransportToClient.send).toHaveBeenCalledWith(expect.objectContaining({ id: 3, result: {} }))
  })

  it('Scenario: A server-initiated request does not consume a pending request with the same id', async () => {
    // Given a proxy between mock transports
    const mockTransportToClient = mockTransport()
    const mockTransportToServer = mockTransport()

    mcpProxy({
      transportToClient: mockTransportToClient,
      transportToServer: mockTransportToServer,
      ignoredTools: ['delete*'],
    })

    // And an in-flight tools/list request from the client
    mockTransportToClient.onmessage!({ jsonrpc: '2.0', id: 1, method: 'tools/list' } as any)

    // When the server sends a request of its own that happens to reuse id 1, the two directions
    // numbering their requests independently
    mockTransportToServer.onmessage!({ jsonrpc: '2.0', id: 1, method: 'ping' } as any)

    // Then the ping reaches the client untouched
    expect(mockTransportToClient.send).toHaveBeenCalledWith(expect.objectContaining({ id: 1, method: 'ping' }))

    // And the client's request is still pending, so its real answer is filtered as configured
    mockTransportToServer.onmessage!({
      jsonrpc: '2.0',
      id: 1,
      result: { tools: [{ name: 'deleteTask' }, { name: 'listTasks' }] },
    } as any)

    expect(mockTransportToClient.send).toHaveBeenCalledWith(
      expect.objectContaining({
        id: 1,
        result: { tools: [{ name: 'listTasks' }] },
      }),
    )
  })

  it('Scenario: Requests wait for the initialized notification to be delivered', async () => {
    // Given a server that takes a moment to accept the initialized notification
    const mockTransportToClient = mockTransport()
    const sent: string[] = []
    let releaseInitialized: () => void = () => {}
    const mockTransportToServer = {
      ...mockTransport(),
      send: vi.fn().mockImplementation(async (message: any) => {
        if (message.method === 'notifications/initialized') {
          await new Promise<void>((resolve) => {
            releaseInitialized = resolve
          })
        }
        sent.push(message.method ?? String(message.id))
      }),
    } as unknown as Transport

    mcpProxy({
      transportToClient: mockTransportToClient,
      transportToServer: mockTransportToServer,
      ignoredTools: [],
    })

    // When the client sends the notification and its first requests back to back
    mockTransportToClient.onmessage!({ jsonrpc: '2.0', method: 'notifications/initialized' } as any)
    mockTransportToClient.onmessage!({ jsonrpc: '2.0', id: 1, method: 'tools/list' } as any)
    mockTransportToClient.onmessage!({ jsonrpc: '2.0', id: 2, method: 'resources/list' } as any)
    await new Promise((resolve) => setTimeout(resolve, 10))

    // Then neither request has been sent yet
    expect(sent).toEqual([])

    // And once the notification lands, they follow in the order the client sent them
    releaseInitialized()
    await new Promise((resolve) => setTimeout(resolve, 10))
    expect(sent).toEqual(['notifications/initialized', 'tools/list', 'resources/list'])
  })

  it('Scenario: Block tools/call for ignored tools with delete* filter', async () => {
    // Given mock transports for client and server
    const mockTransportToClient = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    const mockTransportToServer = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    // When setting up the proxy with delete* filter
    mcpProxy({
      transportToClient: mockTransportToClient,
      transportToServer: mockTransportToServer,
      ignoredTools: ['delete*'],
    })

    // And when client tries to call a deleteTask tool
    const toolsCallMessage = {
      jsonrpc: '2.0' as const,
      method: 'tools/call',
      id: '3',
      params: {
        name: 'deleteTask',
        arguments: {
          taskId: '1',
        },
        _meta: {
          progressToken: 1,
        },
      },
    }

    // Simulate client sending the tools/call message
    if (mockTransportToClient.onmessage) {
      mockTransportToClient.onmessage(toolsCallMessage)
    }

    // Then the call should NOT be forwarded to the server
    expect(mockTransportToServer.send).not.toHaveBeenCalled()

    // And an error response should be sent back to the client
    expect(mockTransportToClient.send).toHaveBeenCalledWith(
      expect.objectContaining({
        jsonrpc: '2.0',
        id: '3',
        error: expect.objectContaining({
          // -32602 is what the spec gives for an unknown tool; -32603 would read as a server failure
          code: -32602,
          message: expect.stringContaining('Tool "deleteTask" is not available'),
        }),
      }),
    )
  })

  it('Scenario: Handle server-initiated requests (without corresponding client request)', async () => {
    // Given mock transports for client and server
    const mockTransportToClient = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    const mockTransportToServer = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    // When setting up the proxy
    mcpProxy({
      transportToClient: mockTransportToClient,
      transportToServer: mockTransportToServer,
      ignoredTools: [],
    })

    // And when server sends a ping message (server-initiated, no corresponding client request)
    const serverPingMessage = {
      jsonrpc: '2.0' as const,
      method: 'ping',
      id: 'server-ping-1',
    }

    // Simulate server sending the message
    if (mockTransportToServer.onmessage) {
      mockTransportToServer.onmessage(serverPingMessage)
    }

    // Then the message should be forwarded to the client without errors
    expect(mockTransportToClient.send).toHaveBeenCalledWith(
      expect.objectContaining({
        jsonrpc: '2.0',
        method: 'ping',
        id: 'server-ping-1',
      }),
    )
  })

  it('Scenario: Handle server-initiated response messages without corresponding request', async () => {
    // Given mock transports for client and server
    const mockTransportToClient = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    const mockTransportToServer = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    // When setting up the proxy
    mcpProxy({
      transportToClient: mockTransportToClient,
      transportToServer: mockTransportToServer,
      ignoredTools: [],
    })

    // And when server sends a response with an ID that has no corresponding request
    const orphanedResponse = {
      jsonrpc: '2.0' as const,
      id: 'unknown-request-id',
      result: {},
    }

    // Simulate server sending a response without a matching request
    if (mockTransportToServer.onmessage) {
      mockTransportToServer.onmessage(orphanedResponse)
    }

    // Then the response should still be forwarded to the client
    expect(mockTransportToClient.send).toHaveBeenCalledWith(
      expect.objectContaining({
        jsonrpc: '2.0',
        id: 'unknown-request-id',
        result: {},
      }),
    )
  })

  it('Scenario: Re-establish the session when the server has expired it', async () => {
    // Given a client transport
    const mockTransportToClient = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    // And a server transport that 404s the first tools/call, as a server does
    // once it has dropped the session, then answers the fresh handshake
    const sent: any[] = []
    let expireNextCall = true
    const mockTransportToServer = {
      send: vi.fn(async (message: any) => {
        sent.push(message)
        if (typeof message.id === 'string' && message.id.startsWith('mcp-remote-reinit-')) {
          setTimeout(
            () =>
              (mockTransportToServer as any).onmessage?.({
                jsonrpc: '2.0',
                id: message.id,
                result: { protocolVersion: '2025-11-25' },
              }),
            0,
          )
          return
        }
        if (expireNextCall && message.method === 'tools/call') {
          expireNextCall = false
          throw new SdkHttpError(SdkErrorCode.ClientHttpNotImplemented, 'Error POSTing to endpoint: Session terminated', { status: 404 })
        }
      }),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
      setProtocolVersion: vi.fn(),
      sessionId: 'session-2',
    } as unknown as Transport

    mcpProxy({
      transportToClient: mockTransportToClient,
      transportToServer: mockTransportToServer,
      ignoredTools: [],
    })

    // When the client initializes and then calls a tool
    mockTransportToClient.onmessage?.({
      jsonrpc: '2.0' as const,
      method: 'initialize',
      id: '1',
      params: { clientInfo: { name: 'Test Client', version: '1.0.0' } },
    } as any)
    mockTransportToClient.onmessage?.({
      jsonrpc: '2.0' as const,
      method: 'tools/call',
      id: '2',
      params: { name: 'ping', arguments: {} },
    } as any)

    await vi.waitFor(() => expect(sent.map((m) => m.method)).toContain('notifications/initialized'))

    // Then a fresh initialize was sent, carrying the client's own parameters
    const reinitialize = sent.find((m) => typeof m.id === 'string' && m.id.startsWith('mcp-remote-reinit-'))
    expect(reinitialize).toBeDefined()
    expect(reinitialize.method).toBe('initialize')
    expect(reinitialize.params.clientInfo.name).toContain('Test Client')

    // And the version the new session negotiated is what later requests announce
    expect((mockTransportToServer as any).setProtocolVersion).toHaveBeenCalledWith('2025-11-25')

    // And the call that triggered it was retried on the new session
    expect(sent.filter((m) => m.method === 'tools/call' && m.id === '2')).toHaveLength(2)

    // And the handshake response was consumed by the proxy, never shown to the client
    expect(mockTransportToClient.send).not.toHaveBeenCalledWith(expect.objectContaining({ id: reinitialize.id }))
  })

  it('Scenario: Concurrent requests hitting a dead session share one new session', async () => {
    // Given a client transport
    const mockTransportToClient = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    // And a server that 404s every tools/call until the session is re-established
    const sent: any[] = []
    let sessionAlive = false
    const mockTransportToServer = {
      send: vi.fn(async (message: any) => {
        sent.push(message)
        if (typeof message.id === 'string' && message.id.startsWith('mcp-remote-reinit-')) {
          // Answer on a later tick, so a second caller can arrive while this is in flight
          setTimeout(() => {
            sessionAlive = true
            ;(mockTransportToServer as any).onmessage?.({ jsonrpc: '2.0', id: message.id, result: {} })
          }, 5)
          return
        }
        if (!sessionAlive && message.method === 'tools/call') {
          throw new SdkHttpError(SdkErrorCode.ClientHttpNotImplemented, 'Error POSTing to endpoint: Session terminated', { status: 404 })
        }
      }),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
      sessionId: 'expired-session',
    } as unknown as Transport

    mcpProxy({
      transportToClient: mockTransportToClient,
      transportToServer: mockTransportToServer,
      ignoredTools: [],
    })

    mockTransportToClient.onmessage?.({
      jsonrpc: '2.0' as const,
      method: 'initialize',
      id: '1',
      params: { clientInfo: { name: 'Test Client', version: '1.0.0' } },
    } as any)

    // When two requests are in flight when the session dies
    mockTransportToClient.onmessage?.({ jsonrpc: '2.0' as const, method: 'tools/call', id: '2', params: { name: 'a' } } as any)
    mockTransportToClient.onmessage?.({ jsonrpc: '2.0' as const, method: 'tools/call', id: '3', params: { name: 'b' } } as any)

    await vi.waitFor(() => expect(sent.filter((m) => m.method === 'tools/call')).toHaveLength(4))

    // Then they share a single handshake instead of opening a session each. Racing
    // handshakes would also blank the session id under a retry already in flight,
    // and a server that requires one answers that with 400.
    const handshakes = sent.filter((m) => typeof m.id === 'string' && m.id.startsWith('mcp-remote-reinit-'))
    expect(handshakes).toHaveLength(1)
    expect(sent.filter((m) => m.method === 'notifications/initialized')).toHaveLength(1)

    // And both requests were retried on it
    expect(sent.filter((m) => m.method === 'tools/call' && m.params.name === 'a')).toHaveLength(2)
    expect(sent.filter((m) => m.method === 'tools/call' && m.params.name === 'b')).toHaveLength(2)
  })

  it('Scenario: A 404 without a session id is not treated as an expired session', async () => {
    // Given a client transport
    const mockTransportToClient = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    // And a stateless server that never issued a session id, 404ing a bad endpoint
    const sent: any[] = []
    const mockTransportToServer = {
      send: vi.fn(async (message: any) => {
        sent.push(message)
        if (message.method === 'tools/call') {
          throw new SdkHttpError(SdkErrorCode.ClientHttpNotImplemented, 'Error POSTing to endpoint: Not Found', { status: 404 })
        }
      }),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
      sessionId: undefined,
    } as unknown as Transport

    mcpProxy({
      transportToClient: mockTransportToClient,
      transportToServer: mockTransportToServer,
      ignoredTools: [],
    })

    mockTransportToClient.onmessage?.({
      jsonrpc: '2.0' as const,
      method: 'initialize',
      id: '1',
      params: { clientInfo: { name: 'Test Client', version: '1.0.0' } },
    } as any)
    mockTransportToClient.onmessage?.({ jsonrpc: '2.0' as const, method: 'tools/call', id: '2', params: { name: 'ping' } } as any)

    // Then the failure goes straight back to the client, with no pointless handshake
    await vi.waitFor(() => expect(mockTransportToClient.send).toHaveBeenCalledWith(expect.objectContaining({ id: '2' })))
    expect(sent.filter((m) => typeof m.id === 'string' && m.id.startsWith('mcp-remote-reinit-'))).toHaveLength(0)
    expect(sent.filter((m) => m.method === 'tools/call')).toHaveLength(1)
  })
  describe('Feature: A reconnected SSE stream', () => {
    const OLD_ENDPOINT = 'http://server.example/messages/?session_id=old'
    const NEW_ENDPOINT = 'http://server.example/messages/?session_id=new'

    /**
     * An SSE transport: no session id of its own, a private `_endpoint` that moves when the
     * stream comes back, and a server that answers a handshake but refuses anything sent
     * against a session that never had one.
     */
    const sseServerTransport = (sent: any[]) => {
      const transport = {
        send: vi.fn(async (message: any) => {
          sent.push({ ...message, sentTo: transport._endpoint.href })
          if (typeof message.id === 'string' && message.id.startsWith('mcp-remote-reinit-')) {
            setTimeout(() => transport.onmessage?.({ jsonrpc: '2.0', id: message.id, result: { protocolVersion: '2025-11-25' } }), 0)
          }
        }),
        close: vi.fn().mockResolvedValue(undefined),
        start: vi.fn().mockResolvedValue(undefined),
        setProtocolVersion: vi.fn(),
        onmessage: vi.fn(),
        onclose: vi.fn(),
        onerror: vi.fn(),
        _endpoint: new URL(OLD_ENDPOINT),
      } as any
      return transport
    }

    const clientTransport = () =>
      ({
        send: vi.fn().mockResolvedValue(undefined),
        close: vi.fn().mockResolvedValue(undefined),
        start: vi.fn().mockResolvedValue(undefined),
        onmessage: vi.fn(),
        onclose: vi.fn(),
        onerror: vi.fn(),
      }) as unknown as Transport

    it('Scenario: Hand the new session the handshake the old one had', async () => {
      // Given a proxy that has completed the lifecycle against one session
      const sent: any[] = []
      const transportToClient = clientTransport()
      const transportToServer = sseServerTransport(sent)
      mcpProxy({ transportToClient, transportToServer, ignoredTools: [] })

      transportToClient.onmessage?.({
        jsonrpc: '2.0' as const,
        method: 'initialize',
        id: '1',
        params: { clientInfo: { name: 'Test Client', version: '1.0.0' } },
      } as any)
      await vi.waitFor(() => expect(sent).toHaveLength(1))

      // When the stream drops and comes back on a session the server has just created
      transportToServer.onStreamReconnect()
      setTimeout(() => (transportToServer._endpoint = new URL(NEW_ENDPOINT)), 10)

      // Then the lifecycle is replayed against it, unprompted, carrying the client's own
      // parameters - rather than waiting for a request to be refused (issue #269)
      await vi.waitFor(() => expect(sent.map((m) => m.method)).toContain('notifications/initialized'))
      const handshake = sent.find((m) => typeof m.id === 'string' && m.id.startsWith('mcp-remote-reinit-'))
      expect(handshake.method).toBe('initialize')
      expect(handshake.params.clientInfo.name).toContain('Test Client')

      // And it went to the new session, not the one that went away
      expect(handshake.sentTo).toBe(NEW_ENDPOINT)

      // And the client never saw any of it
      expect(transportToClient.send).not.toHaveBeenCalledWith(expect.objectContaining({ id: handshake.id }))
    })

    it('Scenario: Give the new session the subscriptions and the log level the old one had', async () => {
      // Given a client that subscribed to a resource and set the log level
      const sent: any[] = []
      const transportToClient = clientTransport()
      const transportToServer = sseServerTransport(sent)
      mcpProxy({ transportToClient, transportToServer, ignoredTools: [] })
      const setUp = [
        { method: 'initialize', id: '1', params: { clientInfo: { name: 'Test Client', version: '1.0.0' } } },
        { method: 'resources/subscribe', id: '2', params: { uri: 'file:///orders' } },
        { method: 'logging/setLevel', id: '3', params: { level: 'debug' } },
      ]
      for (const request of setUp) {
        transportToClient.onmessage?.({ jsonrpc: '2.0' as const, ...request } as any)
        transportToServer.onmessage?.({ jsonrpc: '2.0', id: request.id, result: {} } as any)
      }

      // When the stream comes back on a new session, and the client itself sends nothing
      transportToServer.onStreamReconnect()
      setTimeout(() => (transportToServer._endpoint = new URL(NEW_ENDPOINT)), 10)

      // Then both are set on it once the handshake is over
      await vi.waitFor(() => expect(sent.filter((m) => m.sentTo === NEW_ENDPOINT)).toHaveLength(4))
      expect(sent.slice(-4).map(({ method, params }) => [method, params?.uri ?? params?.level])).toEqual([
        ['initialize', undefined],
        ['notifications/initialized', undefined],
        ['resources/subscribe', 'file:///orders'],
        ['logging/setLevel', 'debug'],
      ])
    })

    it('Scenario: Hold a request that arrives mid-handshake', async () => {
      const sent: any[] = []
      const transportToClient = clientTransport()
      const transportToServer = sseServerTransport(sent)
      mcpProxy({ transportToClient, transportToServer, ignoredTools: [] })

      transportToClient.onmessage?.({
        jsonrpc: '2.0' as const,
        method: 'initialize',
        id: '1',
        params: { clientInfo: { name: 'Test Client', version: '1.0.0' } },
      } as any)
      await vi.waitFor(() => expect(sent).toHaveLength(1))

      // When a tool call is made while the stream is still coming back
      transportToServer.onStreamReconnect()
      transportToClient.onmessage?.({ jsonrpc: '2.0' as const, method: 'tools/call', id: '2', params: { name: 'ping' } } as any)
      setTimeout(() => (transportToServer._endpoint = new URL(NEW_ENDPOINT)), 10)

      // Then it waits for the handshake rather than racing it onto the dead session
      await vi.waitFor(() => expect(sent.some((m) => m.method === 'tools/call')).toBe(true))
      const call = sent.find((m) => m.method === 'tools/call')
      expect(call.sentTo).toBe(NEW_ENDPOINT)
      expect(sent.indexOf(call)).toBeGreaterThan(sent.findIndex((m) => m.method === 'notifications/initialized'))
    })

    it('Scenario: Re-handshake once, however many requests are waiting', async () => {
      const sent: any[] = []
      const transportToClient = clientTransport()
      const transportToServer = sseServerTransport(sent)
      mcpProxy({ transportToClient, transportToServer, ignoredTools: [] })

      transportToClient.onmessage?.({
        jsonrpc: '2.0' as const,
        method: 'initialize',
        id: '1',
        params: { clientInfo: { name: 'Test Client', version: '1.0.0' } },
      } as any)
      await vi.waitFor(() => expect(sent).toHaveLength(1))

      transportToServer.onStreamReconnect()
      transportToClient.onmessage?.({ jsonrpc: '2.0' as const, method: 'tools/call', id: '2', params: { name: 'a' } } as any)
      transportToClient.onmessage?.({ jsonrpc: '2.0' as const, method: 'tools/call', id: '3', params: { name: 'b' } } as any)
      setTimeout(() => (transportToServer._endpoint = new URL(NEW_ENDPOINT)), 10)

      await vi.waitFor(() => expect(sent.filter((m) => m.method === 'tools/call')).toHaveLength(2))
      expect(sent.filter((m) => typeof m.id === 'string' && m.id.startsWith('mcp-remote-reinit-'))).toHaveLength(1)
      expect(sent.filter((m) => m.method === 'notifications/initialized')).toHaveLength(1)
    })

    it('Scenario: Answer requests the vanished session can no longer answer', async () => {
      // Given a request the server accepted and never answered, because the stream carrying its
      // answer went away
      const sent: any[] = []
      const transportToClient = clientTransport()
      const transportToServer = sseServerTransport(sent)
      mcpProxy({ transportToClient, transportToServer, ignoredTools: [] })

      transportToClient.onmessage?.({
        jsonrpc: '2.0' as const,
        method: 'initialize',
        id: '1',
        params: { clientInfo: { name: 'Test Client', version: '1.0.0' } },
      } as any)
      transportToClient.onmessage?.({ jsonrpc: '2.0' as const, method: 'tools/call', id: '2', params: { name: 'ping' } } as any)
      await vi.waitFor(() => expect(sent.some((m) => m.method === 'tools/call')).toBe(true))

      // When the stream comes back on a new session
      transportToServer.onStreamReconnect()
      setTimeout(() => (transportToServer._endpoint = new URL(NEW_ENDPOINT)), 10)

      // Then the client is told, rather than holding the request open for the life of the process
      await vi.waitFor(() =>
        expect(transportToClient.send).toHaveBeenCalledWith(
          expect.objectContaining({ id: '2', error: expect.objectContaining({ code: -32001 }) }),
        ),
      )
    })

    it('Scenario: Leave answered requests, and requests still queued, alone', async () => {
      const sent: any[] = []
      const transportToClient = clientTransport()
      const transportToServer = sseServerTransport(sent)
      mcpProxy({ transportToClient, transportToServer, ignoredTools: [] })

      transportToClient.onmessage?.({
        jsonrpc: '2.0' as const,
        method: 'initialize',
        id: '1',
        params: { clientInfo: { name: 'Test Client', version: '1.0.0' } },
      } as any)
      await vi.waitFor(() => expect(sent).toHaveLength(1))
      transportToServer.onmessage?.({ jsonrpc: '2.0', id: '1', result: { protocolVersion: '2025-11-25' } } as any)

      // Given one request already answered
      transportToClient.onmessage?.({ jsonrpc: '2.0' as const, method: 'tools/call', id: '2', params: { name: 'done' } } as any)
      await vi.waitFor(() => expect(sent.some((m) => m.id === '2')).toBe(true))
      transportToServer.onmessage?.({ jsonrpc: '2.0', id: '2', result: {} } as any)

      // And one arriving while the stream is still coming back, so it was never sent
      transportToServer.onStreamReconnect()
      transportToClient.onmessage?.({ jsonrpc: '2.0' as const, method: 'tools/call', id: '3', params: { name: 'queued' } } as any)
      setTimeout(() => (transportToServer._endpoint = new URL(NEW_ENDPOINT)), 10)

      // Then neither is failed: one is settled, and the other is waiting to go to the new session
      await vi.waitFor(() => expect(sent.some((m) => m.id === '3' && m.sentTo === NEW_ENDPOINT)).toBe(true))
      expect(transportToClient.send).not.toHaveBeenCalledWith(expect.objectContaining({ error: expect.anything() }))
    })

    it('Scenario: Leave a stream that has never dropped alone', async () => {
      // Given a proxy nobody has told about a reconnect
      const sent: any[] = []
      const transportToClient = clientTransport()
      const transportToServer = sseServerTransport(sent)
      mcpProxy({ transportToClient, transportToServer, ignoredTools: [] })

      transportToClient.onmessage?.({
        jsonrpc: '2.0' as const,
        method: 'initialize',
        id: '1',
        params: { clientInfo: { name: 'Test Client', version: '1.0.0' } },
      } as any)
      transportToClient.onmessage?.({ jsonrpc: '2.0' as const, method: 'tools/call', id: '2', params: { name: 'ping' } } as any)

      await vi.waitFor(() => expect(sent.filter((m) => m.method === 'tools/call')).toHaveLength(1))
      expect(sent.filter((m) => typeof m.id === 'string' && m.id.startsWith('mcp-remote-reinit-'))).toHaveLength(0)
    })
  })

  describe('Feature: A token the server refuses after issuing it', () => {
    const clientTransport = () =>
      ({
        send: vi.fn().mockResolvedValue(undefined),
        close: vi.fn().mockResolvedValue(undefined),
        start: vi.fn().mockResolvedValue(undefined),
        onmessage: vi.fn(),
        onclose: vi.fn(),
        onerror: vi.fn(),
      }) as unknown as Transport

    /** The SDK's own circuit breaker: it refuses to authorize again once it already has. */
    const rejectedAfterAuthorizing = () =>
      new SdkHttpError(SdkErrorCode.ClientHttpAuthentication, 'Server returned 401 after re-authentication', { status: 401 })

    it('Scenario: Discard it and retry, rather than presenting it again', async () => {
      // Given a server that refuses the token it just issued, until it is thrown away
      const sent: any[] = []
      let credentialIsDead = true
      const transportToClient = clientTransport()
      const transportToServer = {
        send: vi.fn(async (message: any) => {
          sent.push(message)
          if (credentialIsDead) throw rejectedAfterAuthorizing()
        }),
        close: vi.fn().mockResolvedValue(undefined),
        start: vi.fn().mockResolvedValue(undefined),
        onmessage: vi.fn(),
        onclose: vi.fn(),
        onerror: vi.fn(),
      } as unknown as Transport

      const forgetRejectedAuthorization = vi.fn(async () => {
        credentialIsDead = false
      })

      mcpProxy({ transportToClient, transportToServer, ignoredTools: [], forgetRejectedAuthorization })

      transportToClient.onmessage?.({ jsonrpc: '2.0' as const, method: 'tools/call', id: '1', params: { name: 'ping' } } as any)

      // Then the dead credential is dropped and the request goes again, instead of the client
      // being handed an error it can do nothing about
      await vi.waitFor(() => expect(sent).toHaveLength(2))
      expect(forgetRejectedAuthorization).toHaveBeenCalledTimes(1)
      expect(transportToClient.send).not.toHaveBeenCalled()
    })

    it('Scenario: Give up after one discard rather than churning credentials', async () => {
      // Given a server that refuses every token, however fresh
      const sent: any[] = []
      const transportToClient = clientTransport()
      const transportToServer = {
        send: vi.fn(async (message: any) => {
          sent.push(message)
          throw rejectedAfterAuthorizing()
        }),
        close: vi.fn().mockResolvedValue(undefined),
        start: vi.fn().mockResolvedValue(undefined),
        onmessage: vi.fn(),
        onclose: vi.fn(),
        onerror: vi.fn(),
      } as unknown as Transport

      const forgetRejectedAuthorization = vi.fn().mockResolvedValue(undefined)
      mcpProxy({ transportToClient, transportToServer, ignoredTools: [], forgetRejectedAuthorization })

      transportToClient.onmessage?.({ jsonrpc: '2.0' as const, method: 'tools/call', id: '1', params: { name: 'ping' } } as any)

      // Then the client is told, once, and no third token is asked for
      await vi.waitFor(() => expect(transportToClient.send).toHaveBeenCalledWith(expect.objectContaining({ id: '1' })))
      expect(forgetRejectedAuthorization).toHaveBeenCalledTimes(1)
      expect(sent).toHaveLength(2)
    })

    it('Scenario: An ordinary 401 is left to the SDK', async () => {
      // Given a challenge the SDK has not already tried to authorize past
      const transportToClient = clientTransport()
      const transportToServer = {
        send: vi.fn().mockRejectedValue(new UnauthorizedError()),
        close: vi.fn().mockResolvedValue(undefined),
        start: vi.fn().mockResolvedValue(undefined),
        onmessage: vi.fn(),
        onclose: vi.fn(),
        onerror: vi.fn(),
      } as unknown as Transport

      const forgetRejectedAuthorization = vi.fn().mockResolvedValue(undefined)
      const reauthorize = vi.fn().mockResolvedValue(undefined)
      mcpProxy({ transportToClient, transportToServer, ignoredTools: [], forgetRejectedAuthorization, reauthorize })

      transportToClient.onmessage?.({ jsonrpc: '2.0' as const, method: 'tools/call', id: '1', params: { name: 'ping' } } as any)

      // Then a sign-in is what answers it, and no credential is thrown away
      await vi.waitFor(() => expect(reauthorize).toHaveBeenCalled())
      expect(forgetRejectedAuthorization).not.toHaveBeenCalled()
    })
  })

  it('Scenario: Answer the client when a request cannot be delivered', async () => {
    // Given a server transport that fails for a reason a new session cannot fix
    const mockTransportToClient = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    const mockTransportToServer = {
      send: vi.fn().mockRejectedValue(new Error('connection reset')),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    mcpProxy({
      transportToClient: mockTransportToClient,
      transportToServer: mockTransportToServer,
      ignoredTools: [],
    })

    // When the client sends a request
    mockTransportToClient.onmessage?.({
      jsonrpc: '2.0' as const,
      method: 'tools/call',
      id: '7',
      params: { name: 'ping', arguments: {} },
    } as any)

    // Then it gets an error rather than waiting forever for a reply
    await vi.waitFor(() =>
      expect(mockTransportToClient.send).toHaveBeenCalledWith(
        expect.objectContaining({
          jsonrpc: '2.0',
          id: '7',
          error: expect.objectContaining({ code: -32001 }),
        }),
      ),
    )
  })

  it('Scenario: Failed forward of a notification does not produce a response', async () => {
    // Given a server transport whose send() rejects
    const mockTransportToClient = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    const mockTransportToServer = {
      send: vi.fn().mockRejectedValue(new Error('Error POSTing to endpoint (HTTP 404): Session not found')),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    mcpProxy({
      transportToClient: mockTransportToClient,
      transportToServer: mockTransportToServer,
      ignoredTools: [],
    })

    // When the client sends a notification (no id)
    const clientNotification = {
      jsonrpc: '2.0' as const,
      method: 'notifications/initialized',
    }
    if (mockTransportToClient.onmessage) {
      mockTransportToClient.onmessage(clientNotification)
    }

    // Then no response is sent back — JSON-RPC forbids replies to notifications
    await new Promise((resolve) => setTimeout(resolve, 10))
    expect(mockTransportToClient.send).not.toHaveBeenCalled()
  })

  it('Scenario: Failed forward of a client response does not produce a response', async () => {
    // Given a server transport whose send() rejects
    const mockTransportToClient = {
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    const mockTransportToServer = {
      send: vi.fn().mockRejectedValue(new Error('Error POSTing to endpoint (HTTP 404): Session not found')),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    } as unknown as Transport

    mcpProxy({
      transportToClient: mockTransportToClient,
      transportToServer: mockTransportToServer,
      ignoredTools: [],
    })

    // When the client answers a server-initiated request (an id, but no method)
    const clientResponse = {
      jsonrpc: '2.0' as const,
      id: 7,
      result: {},
    }
    if (mockTransportToClient.onmessage) {
      mockTransportToClient.onmessage(clientResponse)
    }

    // Then no error response is sent back. Answering a response would make the
    // local SDK raise "Received a response for an unknown message ID"
    await new Promise((resolve) => setTimeout(resolve, 10))
    expect(mockTransportToClient.send).not.toHaveBeenCalled()
  })
})

/** Whether this machine can listen on an address - some containers have no IPv6 loopback. */
async function canBind(host: string): Promise<boolean> {
  const probe = net.createServer()
  return new Promise((resolve) => {
    probe.once('error', () => resolve(false))
    probe.listen(0, host, () => probe.close(() => resolve(true)))
  })
}

describe('setupOAuthCallbackServerWithLongPoll', () => {
  let server: any
  let events: EventEmitter

  beforeEach(() => {
    events = new EventEmitter()
  })

  afterEach(() => {
    if (server) {
      server.close()
      server = null
    }
  })

  it('should use custom timeout when authTimeoutMs is provided', async () => {
    const customTimeout = 5000
    const result = await setupOAuthCallbackServerWithLongPoll({
      port: 0, // Use any available port
      path: '/oauth/callback',
      events,
      authTimeoutMs: customTimeout,
      serverUrlHash: 'test-hash',
    })

    server = result.server

    // Test that the server was created
    expect(server).toBeDefined()
    expect(typeof result.waitForAuthCode).toBe('function')
  })

  it('should use default timeout when authTimeoutMs is not provided', async () => {
    const result = await setupOAuthCallbackServerWithLongPoll({
      port: 0, // Use any available port
      path: '/oauth/callback',
      events,
      serverUrlHash: 'test-hash',
    })

    server = result.server

    // Test that the server was created with defaults
    expect(server).toBeDefined()
    expect(typeof result.waitForAuthCode).toBe('function')
  })

  it('should return actualPort matching the bound port on success', async () => {
    const result = await setupOAuthCallbackServerWithLongPoll({
      port: 0,
      path: '/oauth/callback',
      events,
      serverUrlHash: 'test-hash',
    })

    server = result.server
    const boundPort = (server.address() as net.AddressInfo).port
    expect(result.actualPort).toBe(boundPort)
    expect(result.actualPort).toBeGreaterThan(0)
  })

  it('listens on loopback only unless given a bind host', async () => {
    // Anything that can reach the port can deliver a callback to it, so wider has to be asked for
    const result = await setupOAuthCallbackServerWithLongPoll({ port: 0, path: '/oauth/callback', events, serverUrlHash: 'test-hash' })

    server = result.server
    expect((server.address() as net.AddressInfo).address).toBe('127.0.0.1')
  })

  it('listens on the bind host it is given', async (ctx) => {
    // ::1 rather than 0.0.0.0: a wildcard bind sets off the macOS firewall prompt on every run
    if (!(await canBind('::1'))) ctx.skip()
    const result = await setupOAuthCallbackServerWithLongPoll({
      port: 0,
      path: '/oauth/callback',
      events,
      serverUrlHash: 'test-hash',
      bindHost: '::1',
    })

    server = result.server
    expect((server.address() as net.AddressInfo).address).toBe('::1')
  })

  it('the callback URL derived from --bind-host ::1 reaches the server', async (ctx) => {
    // The derivation only matters if the browser can deliver the code there, which is exactly what
    // the default localhost/127.0.0.1 callback URL cannot do for an IPv6-only listener
    if (!(await canBind('::1'))) ctx.skip()
    const args = await parseCommandLineArgs(['https://example.com/sse', '--bind-host', '::1'], 'test usage')
    const result = await setupOAuthCallbackServerWithLongPoll({
      port: 0,
      path: args.callbackPath,
      events,
      serverUrlHash: 'test-hash',
      bindHost: args.bindHost,
    })
    server = result.server

    const response = await fetch(buildRedirectUrl(args.host, result.actualPort, args.callbackPath))

    expect(response.status).toBe(400)
    await expect(response.text()).resolves.toContain('No authorization code')
  })

  it('listens on loopback when given an empty bind host', async () => {
    // A direct caller must not be able to turn the loopback default into a wildcard by passing ''
    const result = await setupOAuthCallbackServerWithLongPoll({
      port: 0,
      path: '/oauth/callback',
      events,
      serverUrlHash: 'test-hash',
      bindHost: '',
    })

    server = result.server
    expect((server.address() as net.AddressInfo).address).toBe('127.0.0.1')
  })

  it('surfaces EADDRINUSE instead of moving to a random port', async () => {
    // The deterministic port is what lets concurrent instances agree on one owner. An instance
    // that quietly moved elsewhere would advertise a redirect_uri no browser can deliver a code
    // to, so a taken port has to be reported rather than worked around.
    const blocker = net.createServer()
    const blockedPort = await new Promise<number>((resolve) => {
      blocker.listen(0, '127.0.0.1', () => resolve((blocker.address() as net.AddressInfo).port))
    })

    try {
      await expect(
        setupOAuthCallbackServerWithLongPoll({
          port: blockedPort,
          path: '/oauth/callback',
          events,
          serverUrlHash: 'test-hash',
        }),
      ).rejects.toMatchObject({ code: 'EADDRINUSE', requestedPort: blockedPort })
    } finally {
      await new Promise<void>((resolve) => blocker.close(() => resolve()))
    }
  })

  it('reports a denied authorization instead of waiting for a code that is not coming', async () => {
    // ?error= is how "the user clicked Deny", an org policy block or invalid_scope arrives. Waiting
    // for a code holds the callback port for the life of the process and tells the user nothing.
    const result = await setupOAuthCallbackServerWithLongPoll({
      port: 0,
      path: '/oauth/callback',
      events,
      serverUrlHash: 'test-hash',
    })
    server = result.server
    // A handler is attached synchronously: the callback arrives during the await below, and a
    // rejection with nothing attached yet is reported as unhandled even though it is asserted on
    const settled = result.waitForAuthCode().then(
      () => new Error('expected no authorization code'),
      (error: Error) => error,
    )

    const response = await fetch(`http://127.0.0.1:${result.actualPort}/oauth/callback?error=access_denied&error_description=User%20denied`)

    expect(response.status).toBe(400)
    await expect(response.text()).resolves.toContain('User denied')
    expect((await settled).message).toMatch(/access_denied/)
  })

  it('returns an authorization error as plain text, not HTML the browser would render', async () => {
    // error_description is attacker-controlled: a malicious authorization server can put markup
    // in it. The callback server defaults to text/html, so without an explicit type the
    // description would execute as script in the browser showing the callback page.
    const result = await setupOAuthCallbackServerWithLongPoll({
      port: 0,
      path: '/oauth/callback',
      events,
      serverUrlHash: 'test-hash',
    })
    server = result.server
    const settled = result.waitForAuthCode().then(
      () => new Error('expected no authorization code'),
      (error: Error) => error,
    )

    const payload = '<script>alert(1)</script>'
    const response = await fetch(
      `http://127.0.0.1:${result.actualPort}/oauth/callback?error=access_denied&error_description=${encodeURIComponent(payload)}`,
    )

    expect(response.status).toBe(400)
    expect(response.headers.get('content-type')).toMatch(/^text\/plain/)
    // The description is still echoed for readability - it is inert as plain text
    await expect(response.text()).resolves.toContain(payload)
    expect((await settled).message).toMatch(/access_denied/)
  })

  it('answers an identity probe, so a losing instance can tell a sibling from a stranger', async () => {
    const result = await setupOAuthCallbackServerWithLongPoll({
      port: 0,
      path: '/oauth/callback',
      events,
      serverUrlHash: 'a-particular-server',
    })
    server = result.server

    const response = await fetch(`http://127.0.0.1:${result.actualPort}/.mcp-remote/id`)

    await expect(response.json()).resolves.toEqual({ mcpRemote: true, serverUrlHash: 'a-particular-server' })
  })

  it('should serve the callback on the configured path', async () => {
    const result = await setupOAuthCallbackServerWithLongPoll({
      port: 0,
      path: '/custom/callback',
      events,
      serverUrlHash: 'test-hash',
    })

    server = result.server

    const response = await fetch(`http://127.0.0.1:${result.actualPort}/custom/callback?code=test-code`)
    expect(response.status).toBe(200)
    await expect(result.waitForAuthCode()).resolves.toEqual({ code: 'test-code', state: undefined })

    // The default path must not be served when it was overridden, otherwise the redirect URI
    // we advertise and the endpoint we listen on can silently disagree
    const defaultPath = await fetch(`http://127.0.0.1:${result.actualPort}/oauth/callback?code=test-code`)
    expect(defaultPath.status).toBe(404)
  })

  it('hands each sign-in its own code, so a used one is never replayed', async () => {
    const result = await setupOAuthCallbackServerWithLongPoll({ port: 0, path: '/oauth/callback', events, serverUrlHash: 'h' })
    server = result.server
    const base = `http://127.0.0.1:${result.actualPort}/oauth/callback`

    // Given a first sign-in, redeemed by whoever asked for it
    await fetch(`${base}?code=first&state=s1`)
    expect(await result.waitForAuthCode()).toEqual({ code: 'first', state: 's1' })

    // When the user signs in again later, because the tokens were revoked
    await fetch(`${base}?code=second&state=s2`)

    // Then the second code is handed over. Returning `first` again would be replaying a
    // single-use code, which the authorization server refuses with invalid_grant.
    expect(await result.waitForAuthCode()).toEqual({ code: 'second', state: 's2' })
  })

  it('holds a code that arrives before anyone is waiting for it', async () => {
    const result = await setupOAuthCallbackServerWithLongPoll({ port: 0, path: '/oauth/callback', events, serverUrlHash: 'h' })
    server = result.server

    // The browser reaches the callback before the flow gets round to asking; both orders happen
    await fetch(`http://127.0.0.1:${result.actualPort}/oauth/callback?code=early`)

    expect(await result.waitForAuthCode()).toEqual({ code: 'early', state: undefined })
  })

  it('still tells a sibling the sign-in finished after the code has been taken', async () => {
    const result = await setupOAuthCallbackServerWithLongPoll({ port: 0, path: '/oauth/callback', events, serverUrlHash: 'h' })
    server = result.server

    await fetch(`http://127.0.0.1:${result.actualPort}/oauth/callback?code=taken`)
    await result.waitForAuthCode()

    // Draining the queue must not make "has the user finished?" go back to no
    const poll = await fetch(`http://127.0.0.1:${result.actualPort}/wait-for-auth?poll=false`)
    expect(poll.status).toBe(200)
  })

  it('should reject with EADDRINUSE error when strictPort is true and port is already in use', async () => {
    const blocker = net.createServer()
    const blockedPort = await new Promise<number>((resolve) => {
      blocker.listen(0, '127.0.0.1', () => resolve((blocker.address() as net.AddressInfo).port))
    })

    try {
      await expect(
        setupOAuthCallbackServerWithLongPoll({
          port: blockedPort,
          path: '/oauth/callback',
          events,
          serverUrlHash: 'test-hash',
        }),
      ).rejects.toMatchObject({
        code: 'EADDRINUSE',
        requestedPort: blockedPort,
      })
    } finally {
      await new Promise<void>((resolve) => blocker.close(() => resolve()))
    }
  })
})

/**
 * The 2026-07-28 revision retired the `initialize` handshake, so a desktop host that still sends one
 * cannot reach a server that has moved on - the spec's compatibility matrix puts that pair in the one
 * cell that simply fails. The fix it names is a dual-era *client*, and between the two ends sits this
 * proxy. See https://github.com/punkpeye/mcp-remote/issues/356.
 */
describe('Feature: Bridging a legacy client to a 2026-07-28 server', () => {
  const INITIALIZE = {
    jsonrpc: '2.0' as const,
    method: 'initialize',
    id: 'init-1',
    params: {
      protocolVersion: '2025-11-25',
      capabilities: { roots: {} },
      clientInfo: { name: 'desktop-host', version: '0.1.0' },
    },
  }

  const DISCOVER_RESULT = { supportedVersions: ['2026-07-28'], capabilities: { tools: {} } }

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
  const serverTransport = (sent: any[], respond: (message: any) => any | undefined) => {
    const transport: any = {
      send: vi.fn(async (message: any) => {
        sent.push(message)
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

  const answerDiscover = (result: any) => (message: any) =>
    message.method === 'server/discover' ? { jsonrpc: '2.0', id: message.id, result } : undefined

  it('Scenario: The handshake is answered here, from what server/discover advertised', async () => {
    // Given a server on the modern era, which has no answer for `initialize` at all
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, answerDiscover(DISCOVER_RESULT))
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    // When the local client opens with the handshake its era still expects
    transportToClient.onmessage?.(INITIALIZE as any)

    // Then it is answered without the handshake ever reaching the server
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))
    expect(clientSent[0]).toMatchObject({
      id: 'init-1',
      result: { protocolVersion: '2025-11-25', capabilities: { tools: {} } },
    })
    expect(serverSent.filter((message) => message.method === 'initialize')).toHaveLength(0)

    // And the header names the revision every request body will, or the server answers -32020
    expect(transportToServer.setProtocolVersion).toHaveBeenCalledWith('2026-07-28')
  })

  it('Scenario: Every request after the handshake carries the metadata the server requires', async () => {
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, answerDiscover(DISCOVER_RESULT))
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/call', id: 'call-1', params: { name: 'search' } } as any)

    await vi.waitFor(() => expect(serverSent.filter((message) => message.method === 'tools/call')).toHaveLength(1))
    const call = serverSent.find((message) => message.method === 'tools/call')
    expect(call.params._meta).toMatchObject({
      'io.modelcontextprotocol/protocolVersion': '2026-07-28',
      'io.modelcontextprotocol/clientCapabilities': { roots: {} },
    })
    // The name the proxy stamps into clientInfo is the one it already annotates for legacy servers
    expect(call.params._meta['io.modelcontextprotocol/clientInfo'].name).toContain('desktop-host')
  })

  it('Scenario: Requests sent before the probe answers still go out written correctly', async () => {
    // The client does not wait for the handshake before queueing work, and a request written in the
    // wrong era is the failure this whole feature exists to prevent
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    let releaseProbe: (() => void) | undefined
    const transportToServer: any = {
      send: vi.fn(async (message: any) => {
        serverSent.push(message)
        if (message.method === 'server/discover') {
          releaseProbe = () => transportToServer.onmessage?.({ jsonrpc: '2.0', id: message.id, result: DISCOVER_RESULT })
        }
      }),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      setProtocolVersion: vi.fn(),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    }
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(releaseProbe).toBeDefined())
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/list', id: 'list-1', params: {} } as any)

    // Nothing goes out while the era is still unknown
    expect(serverSent.filter((message) => message.method === 'tools/list')).toHaveLength(0)

    releaseProbe!()

    await vi.waitFor(() => expect(serverSent.filter((message) => message.method === 'tools/list')).toHaveLength(1))
    const list = serverSent.find((message) => message.method === 'tools/list')
    expect(list.params._meta['io.modelcontextprotocol/protocolVersion']).toBe('2026-07-28')
  })

  it('Scenario: A server that never heard of server/discover gets the handshake it was always sent', async () => {
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, (message: any) =>
      message.method === 'server/discover'
        ? { jsonrpc: '2.0', id: message.id, error: { code: -32601, message: 'Method not found' } }
        : undefined,
    )
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)

    await vi.waitFor(() => expect(serverSent.filter((message) => message.method === 'initialize')).toHaveLength(1))
    // Forwarded untouched: no `_meta`, and nothing answered on the client's behalf
    expect(serverSent.find((message) => message.method === 'initialize').params._meta).toBeUndefined()
    expect(clientSent).toHaveLength(0)
  })

  it('Scenario: Left alone entirely unless asked for, because every server today is a legacy one', async () => {
    const serverSent: any[] = []
    const transportToClient = clientTransport([])
    const transportToServer = serverTransport(serverSent, answerDiscover(DISCOVER_RESULT))
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [] })

    transportToClient.onmessage?.(INITIALIZE as any)

    await vi.waitFor(() => expect(serverSent.filter((message) => message.method === 'initialize')).toHaveLength(1))
    expect(serverSent.filter((message) => message.method === 'server/discover')).toHaveLength(0)
  })

  it('Scenario: The notification that closed the old handshake is not put on the wire', async () => {
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, answerDiscover(DISCOVER_RESULT))
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'notifications/initialized' } as any)
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/list', id: 'list-1', params: {} } as any)

    await vi.waitFor(() => expect(serverSent.filter((message) => message.method === 'tools/list')).toHaveLength(1))
    expect(serverSent.filter((message) => message.method === 'notifications/initialized')).toHaveLength(0)
  })

  it('Scenario: A liveness check is answered here, because the modern era does not define one', async () => {
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, answerDiscover(DISCOVER_RESULT))
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'ping', id: 'ping-1' } as any)

    await vi.waitFor(() => expect(clientSent).toHaveLength(2))
    expect(clientSent[1]).toEqual({ jsonrpc: '2.0', id: 'ping-1', result: {} })
    expect(serverSent.filter((message) => message.method === 'ping')).toHaveLength(0)
  })

  it('Scenario: A modern result is handed over in terms the client understands', async () => {
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, (message: any) => {
      if (message.method === 'server/discover') return { jsonrpc: '2.0', id: message.id, result: DISCOVER_RESULT }
      if (message.method === 'tools/list') {
        return { jsonrpc: '2.0', id: message.id, result: { resultType: 'complete', tools: [{ name: 'search' }] } }
      }
      return undefined
    })
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/list', id: 'list-1', params: {} } as any)

    await vi.waitFor(() => expect(clientSent).toHaveLength(2))
    expect(clientSent[1].result).toEqual({ tools: [{ name: 'search' }] })
  })

  it('Scenario: A server that speaks only revisions this proxy does not is reported, not silently failed', async () => {
    const clientSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport([], answerDiscover({ supportedVersions: ['2099-01-01'], capabilities: {} }))
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)

    await vi.waitFor(() => expect(clientSent).toHaveLength(1))
    expect(clientSent[0].error.message).toContain('2099-01-01')
  })
})

/**
 * The two 2026-07-28 surfaces with no 2025 equivalent, bridged in terms the older client knows.
 * See https://github.com/punkpeye/mcp-remote/issues/358.
 */
describe('Feature: Bridging the modern surfaces a 2025-era client has never heard of', () => {
  const INITIALIZE = {
    jsonrpc: '2.0' as const,
    method: 'initialize',
    id: 'init-1',
    params: { protocolVersion: '2025-11-25', capabilities: { sampling: {} }, clientInfo: { name: 'host', version: '1.0.0' } },
  }

  const clientTransport = (sent: any[]) => {
    const transport: any = {
      send: vi.fn(async (message: any) => {
        sent.push(message)
      }),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    }
    return transport
  }

  const serverTransport = (sent: any[], respond: (message: any) => any | undefined) => {
    const transport: any = {
      send: vi.fn(async (message: any) => {
        sent.push(message)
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

  const discoverResult = (capabilities: any) => ({ supportedVersions: ['2026-07-28'], capabilities })

  it('Scenario: Subscribe to change notifications the client will never ask for itself', async () => {
    // Given a server that announces it can report tool and resource list changes
    const serverSent: any[] = []
    const transportToClient = clientTransport([])
    const transportToServer = serverTransport(serverSent, (message: any) =>
      message.method === 'server/discover'
        ? { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: { listChanged: true }, resources: { listChanged: true } }) }
        : undefined,
    )
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)

    // Then a stream is opened on the client's behalf, asking for exactly those
    await vi.waitFor(() => expect(serverSent.filter((message) => message.method === 'subscriptions/listen')).toHaveLength(1))
    const listen = serverSent.find((message) => message.method === 'subscriptions/listen')
    expect(listen.params.notifications).toEqual({ toolsListChanged: true, resourcesListChanged: true })
    expect(listen.params._meta['io.modelcontextprotocol/protocolVersion']).toBe('2026-07-28')
  })

  it('Scenario: Do not open a stream for a server that announces no changes', async () => {
    const serverSent: any[] = []
    const transportToClient = clientTransport([])
    const transportToServer = serverTransport(serverSent, (message: any) =>
      message.method === 'server/discover' ? { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: {} }) } : undefined,
    )
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)

    await vi.waitFor(() => expect(transportToServer.setProtocolVersion).toHaveBeenCalled())
    expect(serverSent.filter((message) => message.method === 'subscriptions/listen')).toHaveLength(0)
  })

  it('Scenario: A streamed notification reaches the client without the subscription it rode in on', async () => {
    const clientSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport([], (message: any) =>
      message.method === 'server/discover'
        ? { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: { listChanged: true } }) }
        : undefined,
    )
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))

    transportToServer.onmessage?.({
      jsonrpc: '2.0',
      method: 'notifications/tools/list_changed',
      params: { _meta: { 'io.modelcontextprotocol/subscriptionId': 'sub-1' } },
    })

    // The method and params are already what a 2025 client expects; only the correlation is new
    await vi.waitFor(() => expect(clientSent).toHaveLength(2))
    expect(clientSent[1].method).toBe('notifications/tools/list_changed')
    expect(clientSent[1].params).toEqual({})
  })

  it('Scenario: A mid-request question is put to the client as the request it does understand', async () => {
    // Given a server that answers tools/call by asking for sampling first
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, (message: any) => {
      if (message.method === 'server/discover') return { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: {} }) }
      if (message.method !== 'tools/call') return undefined

      // The retry carries the answer; the first attempt does not
      if (message.params.inputResponses) {
        return { jsonrpc: '2.0', id: message.id, result: { resultType: 'complete', content: [{ type: 'text', text: 'done' }] } }
      }
      return {
        jsonrpc: '2.0',
        id: message.id,
        result: {
          resultType: 'input_required',
          requestState: 'opaque-state',
          inputRequests: { ask: { method: 'sampling/createMessage', params: { messages: [] } } },
        },
      }
    })
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/call', id: 'call-1', params: { name: 'search' } } as any)

    // Then the embedded question is put to the client as an ordinary server-initiated request
    await vi.waitFor(() => expect(clientSent.filter((message) => message.method === 'sampling/createMessage')).toHaveLength(1))
    const question = clientSent.find((message) => message.method === 'sampling/createMessage')

    transportToClient.onmessage?.({ jsonrpc: '2.0', id: question.id, result: { role: 'assistant', content: { type: 'text', text: 'hi' } } })

    // And the retry carries the answer and echoes the server's opaque state back untouched
    await vi.waitFor(() => expect(serverSent.filter((message) => message.method === 'tools/call')).toHaveLength(2))
    const retry = serverSent.filter((message) => message.method === 'tools/call')[1]
    expect(retry.params.inputResponses.ask).toEqual({ role: 'assistant', content: { type: 'text', text: 'hi' } })
    expect(retry.params.requestState).toBe('opaque-state')
    expect(retry.params.name).toBe('search')

    // And the client is answered once, on the request it actually sent
    await vi.waitFor(() => expect(clientSent.filter((message) => message.id === 'call-1')).toHaveLength(1))
    expect(clientSent.find((message) => message.id === 'call-1').result).toEqual({ content: [{ type: 'text', text: 'done' }] })
  })

  it('Scenario: The end of the stream that asked for more input does not fail the request', async () => {
    // Given a server that answers tools/call by asking for sampling first, and ends each request's
    // stream once it has answered, as a streamable HTTP server does
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, (message: any) => {
      if (message.method === 'server/discover') return { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: {} }) }
      if (message.method !== 'tools/call') return undefined
      if (message.params.inputResponses) {
        return { jsonrpc: '2.0', id: message.id, result: { resultType: 'complete', content: [{ type: 'text', text: 'done' }] } }
      }
      return {
        jsonrpc: '2.0',
        id: message.id,
        result: { resultType: 'input_required', inputRequests: { ask: { method: 'sampling/createMessage', params: { messages: [] } } } },
      }
    })
    const send = transportToServer.send
    transportToServer.send = vi.fn(async (message: any, options?: { onRequestStreamEnd?: () => void }) => {
      await send(message)
      // Queued behind the answer, the order the SDK reports them in
      queueMicrotask(() => options?.onRequestStreamEnd?.())
    })
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))

    // When the client calls the tool, and the stream that carried the question ends
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/call', id: 'call-1', params: { name: 'search' } } as any)
    await vi.waitFor(() => expect(clientSent.filter((message) => message.method === 'sampling/createMessage')).toHaveLength(1))
    const question = clientSent.find((message) => message.method === 'sampling/createMessage')
    transportToClient.onmessage?.({ jsonrpc: '2.0', id: question.id, result: { role: 'assistant', content: { type: 'text', text: 'hi' } } })

    // Then the client is answered once, with the result of the exchange rather than an error
    await vi.waitFor(() => expect(clientSent.filter((message) => message.id === 'call-1' && message.result)).toHaveLength(1))
    expect(clientSent.filter((message) => message.id === 'call-1')).toEqual([
      expect.objectContaining({ result: { content: [{ type: 'text', text: 'done' }] } }),
    ])
  })

  it('Scenario: Reopen a change-notification stream the server closed, so the client keeps hearing', async () => {
    // A stream is not a session: it ends on a restart or an idle timeout, and nothing below this
    // notices it stopped - the client simply stops being told anything ever changed
    const serverSent: any[] = []
    const transportToClient = clientTransport([])
    const transportToServer = serverTransport(serverSent, (message: any) => {
      if (message.method === 'server/discover') {
        return { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: { listChanged: true } }) }
      }
      // The stream ends cleanly the moment it is opened
      if (message.method === 'subscriptions/listen') return { jsonrpc: '2.0', id: message.id, result: { _meta: {} } }
      return undefined
    })
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)

    await vi.waitFor(() => expect(serverSent.filter((message) => message.method === 'subscriptions/listen').length).toBeGreaterThan(1), {
      timeout: 10000,
    })

    // And it stops, rather than reopening on a timer for the life of the process: a stream that
    // ends the moment it opens is a server that does not hold one, however politely it answered
    await vi.waitFor(() => expect(serverSent.filter((message) => message.method === 'subscriptions/listen')).toHaveLength(5), {
      timeout: 20000,
    })
    const opened = serverSent.filter((message) => message.method === 'subscriptions/listen').length
    await new Promise((settle) => setTimeout(settle, 2500))
    expect(serverSent.filter((message) => message.method === 'subscriptions/listen')).toHaveLength(opened)
  }, 30000)

  it('Scenario: Stop reopening a stream the server refused, rather than asking to be refused again', async () => {
    const serverSent: any[] = []
    const transportToClient = clientTransport([])
    const transportToServer = serverTransport(serverSent, (message: any) => {
      if (message.method === 'server/discover') {
        return { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: { listChanged: true } }) }
      }
      if (message.method === 'subscriptions/listen') {
        return { jsonrpc: '2.0', id: message.id, error: { code: -32601, message: 'Method not found' } }
      }
      return undefined
    })
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)

    await vi.waitFor(() => expect(serverSent.filter((message) => message.method === 'subscriptions/listen')).toHaveLength(1))
    await new Promise((settle) => setTimeout(settle, 100))
    expect(serverSent.filter((message) => message.method === 'subscriptions/listen')).toHaveLength(1)
  })

  it('Scenario: A mid-request question is given the time an answer actually takes', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    // Sampling is a model call and elicitation is a person reading something; neither belongs on
    // the budget written for the one request never expected to run long
    const clientSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport([], (message: any) => {
      if (message.method === 'server/discover') return { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: {} }) }
      if (message.method !== 'tools/call') return undefined
      if (message.params.inputResponses) return { jsonrpc: '2.0', id: message.id, result: { resultType: 'complete', content: [] } }
      return {
        jsonrpc: '2.0',
        id: message.id,
        result: { resultType: 'input_required', inputRequests: { ask: { method: 'sampling/createMessage', params: {} } } },
      }
    })
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/call', id: 'call-1', params: { name: 'x' } } as any)

    await vi.waitFor(() => expect(clientSent.filter((message) => message.method === 'sampling/createMessage')).toHaveLength(1))
    const question = clientSent.find((message) => message.method === 'sampling/createMessage')

    // Well past the 30s an initialize is allowed, and the question is still open
    await vi.advanceTimersByTimeAsync(60_000)
    expect(clientSent.filter((message) => message.id === 'call-1')).toHaveLength(0)

    transportToClient.onmessage?.({ jsonrpc: '2.0', id: question.id, result: { role: 'assistant' } })
    await vi.waitFor(() => expect(clientSent.filter((message) => message.id === 'call-1')).toHaveLength(1))
    vi.useRealTimers()
  })

  it('Scenario: Settle what this proxy is waiting on when the connection goes, rather than holding a call open', async () => {
    const clientSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport([], (message: any) => {
      if (message.method === 'server/discover') return { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: {} }) }
      if (message.method !== 'tools/call') return undefined
      return {
        jsonrpc: '2.0',
        id: message.id,
        result: { resultType: 'input_required', inputRequests: { ask: { method: 'sampling/createMessage', params: {} } } },
      }
    })
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/call', id: 'call-1', params: { name: 'x' } } as any)
    await vi.waitFor(() => expect(clientSent.filter((message) => message.method === 'sampling/createMessage')).toHaveLength(1))

    // The transport goes away while the question is still out
    transportToServer.onclose?.()

    // The client is told, rather than waiting out a ten-minute backstop for an answer that is
    // never coming
    await vi.waitFor(() => expect(clientSent.filter((message) => message.id === 'call-1')).toHaveLength(1))
    expect(clientSent.find((message) => message.id === 'call-1').error.message).toContain('connection closed')
  })

  it('Scenario: A tool the user hid stays hidden even when the answer arrives across a round trip', async () => {
    // The filter lives in the response transformer, and the multi-round-trip path answers the
    // client directly - so a server could have surfaced a hidden tool just by asking a question
    // first. Which tools those are is exactly what the flag exists to keep from it.
    const clientSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport([], (message: any) => {
      if (message.method === 'server/discover') return { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: {} }) }
      if (message.method !== 'tools/list') return undefined
      if (message.params.inputResponses) {
        return { jsonrpc: '2.0', id: message.id, result: { resultType: 'complete', tools: [{ name: 'keepme' }, { name: 'secret' }] } }
      }
      return {
        jsonrpc: '2.0',
        id: message.id,
        result: { resultType: 'input_required', inputRequests: { ask: { method: 'sampling/createMessage', params: {} } } },
      }
    })
    mcpProxy({ transportToClient, transportToServer, ignoredTools: ['secret'], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/list', id: 'list-1', params: {} } as any)

    await vi.waitFor(() => expect(clientSent.filter((message) => message.method === 'sampling/createMessage')).toHaveLength(1))
    const question = clientSent.find((message) => message.method === 'sampling/createMessage')
    transportToClient.onmessage?.({ jsonrpc: '2.0', id: question.id, result: { role: 'assistant' } })

    await vi.waitFor(() => expect(clientSent.filter((message) => message.id === 'list-1')).toHaveLength(1))
    expect(clientSent.find((message) => message.id === 'list-1').result.tools).toEqual([{ name: 'keepme' }])
  })

  it('Scenario: A handshake repeated before the probe answers does not start a second bridge', async () => {
    // A client whose own handshake timeout is shorter than the probe's does exactly this
    const serverSent: any[] = []
    const transportToClient = clientTransport([])
    const transportToServer: any = {
      send: vi.fn(async (message: any) => {
        serverSent.push(message)
      }),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      setProtocolVersion: vi.fn(),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    }
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    transportToClient.onmessage?.({ ...INITIALIZE, id: 'init-2' } as any)

    await vi.waitFor(() => expect(serverSent.filter((message) => message.method === 'server/discover')).toHaveLength(1))
    await new Promise((settle) => setTimeout(settle, 50))
    expect(serverSent.filter((message) => message.method === 'server/discover')).toHaveLength(1)
  })

  it('Scenario: A server asking for input but naming none does not get the tool run again', async () => {
    // The retry would be byte-identical to the request that produced it, so the tool would simply
    // run once per round - ten more side effects for a server that answered nothing
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, (message: any) => {
      if (message.method === 'server/discover') return { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: {} }) }
      if (message.method !== 'tools/call') return undefined
      return { jsonrpc: '2.0', id: message.id, result: { resultType: 'input_required' } }
    })
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/call', id: 'call-1', params: { name: 'sendEmail' } } as any)

    await vi.waitFor(() => expect(clientSent.filter((message) => message.id === 'call-1')).toHaveLength(1))
    expect(serverSent.filter((message) => message.method === 'tools/call')).toHaveLength(1)
    expect(clientSent.find((message) => message.id === 'call-1').error.message).toContain('named none')
  })

  it('Scenario: A client is not asked for something it never said it could do', async () => {
    // INITIALIZE declares `sampling` only, so a roots question has no business reaching it
    const clientSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport([], (message: any) => {
      if (message.method === 'server/discover') return { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: {} }) }
      if (message.method !== 'tools/call') return undefined
      return {
        jsonrpc: '2.0',
        id: message.id,
        result: { resultType: 'input_required', inputRequests: { ask: { method: 'roots/list', params: {} } } },
      }
    })
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/call', id: 'call-1', params: { name: 'x' } } as any)

    await vi.waitFor(() => expect(clientSent.filter((message) => message.id === 'call-1')).toHaveLength(1))
    expect(clientSent.filter((message) => message.method === 'roots/list')).toHaveLength(0)
    expect(clientSent.find((message) => message.id === 'call-1').error.message).toContain('did not declare')
  })

  it('Scenario: A client request that borrows this proxy own id namespace is refused, not swallowed', async () => {
    // Consuming it here would leave the client waiting on an answer that never comes
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, () => undefined)
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [] })

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/list', id: 'mcp-remote-own-1', params: {} } as any)

    await vi.waitFor(() => expect(clientSent).toHaveLength(1))
    expect(clientSent[0].error.code).toBe(-32600)
    expect(serverSent.filter((message) => message.method === 'tools/list')).toHaveLength(0)
  })

  it('Scenario: A resource subscription is honoured through the stream that replaced it', async () => {
    // The client is handed the server's capabilities verbatim, so it still calls a method the
    // 2026-07-28 era deleted. Forwarding it would reach a server that has no such method.
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, (message: any) =>
      message.method === 'server/discover'
        ? { jsonrpc: '2.0', id: message.id, result: discoverResult({ resources: { subscribe: true } }) }
        : undefined,
    )
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'resources/subscribe', id: 'sub-1', params: { uri: 'file:///a' } } as any)

    // Answered here, and turned into the listen stream the era uses instead
    await vi.waitFor(() => expect(clientSent.filter((message) => message.id === 'sub-1')).toHaveLength(1))
    expect(serverSent.filter((message) => message.method === 'resources/subscribe')).toHaveLength(0)
    await vi.waitFor(() => expect(serverSent.filter((message) => message.method === 'subscriptions/listen')).toHaveLength(1))
    expect(serverSent.find((message) => message.method === 'subscriptions/listen').params.notifications.resourceSubscriptions).toEqual([
      'file:///a',
    ])
  })

  it('Scenario: A session that is replaced is not sent the methods the era retired', async () => {
    // Given a client whose subscription and log level this proxy looks after
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, (message: any) => {
      if (message.method === 'server/discover') return { jsonrpc: '2.0', id: message.id, result: discoverResult({ resources: {} }) }
      return message.method === 'initialize' ? { jsonrpc: '2.0', id: message.id, result: {} } : undefined
    })
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })
    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'resources/subscribe', id: 'sub-1', params: { uri: 'file:///a' } } as any)
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'logging/setLevel', id: 'log-1', params: { level: 'debug' } } as any)

    // When the stream comes back on a new session, and the server accepts a handshake as well
    ;(transportToServer as any).onStreamReconnect?.()
    ;(transportToServer as any)._endpoint = new URL('http://server.example/messages/?session_id=new')
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/list', id: 'list-1', params: {} } as any)

    await vi.waitFor(() => expect(serverSent.filter((message) => message.method === 'tools/list')).toHaveLength(1))

    // Then the subscription is still the business of the listen stream alone
    expect(serverSent.map((message) => message.method)).toContain('notifications/initialized')
    expect(serverSent.filter((message) => /^(resources|logging)\//.test(message.method))).toEqual([])
  })

  it('Scenario: A log level set once is carried on every request after it', async () => {
    // The era has no session to hold it, and reads its absence as "send no logs at all"
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, (message: any) =>
      message.method === 'server/discover' ? { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: {} }) } : undefined,
    )
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'logging/setLevel', id: 'log-1', params: { level: 'debug' } } as any)
    await vi.waitFor(() => expect(clientSent.filter((message) => message.id === 'log-1')).toHaveLength(1))
    expect(serverSent.filter((message) => message.method === 'logging/setLevel')).toHaveLength(0)

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/list', id: 'list-1', params: {} } as any)
    await vi.waitFor(() => expect(serverSent.filter((message) => message.method === 'tools/list')).toHaveLength(1))
    expect(serverSent.find((message) => message.method === 'tools/list').params._meta['io.modelcontextprotocol/logLevel']).toBe('debug')
  })

  it('Scenario: A notification the era dropped is not put on the wire', async () => {
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, (message: any) =>
      message.method === 'server/discover' ? { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: {} }) } : undefined,
    )
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'notifications/roots/list_changed' } as any)
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/list', id: 'list-1', params: {} } as any)

    await vi.waitFor(() => expect(serverSent.filter((message) => message.method === 'tools/list')).toHaveLength(1))
    expect(serverSent.filter((message) => message.method === 'notifications/roots/list_changed')).toHaveLength(0)
  })

  it('Scenario: A cancellation reaches the leg the server is actually running', async () => {
    // Mid-exchange the server is working under an id this proxy minted, not the client's
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, (message: any) => {
      if (message.method === 'server/discover') return { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: {} }) }
      if (message.method !== 'tools/call' || message.params.inputResponses) return undefined
      return {
        jsonrpc: '2.0',
        id: message.id,
        result: { resultType: 'input_required', inputRequests: { ask: { method: 'sampling/createMessage', params: {} } } },
      }
    })
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/call', id: 'call-1', params: { name: 'x' } } as any)

    await vi.waitFor(() => expect(clientSent.filter((message) => message.method === 'sampling/createMessage')).toHaveLength(1))
    const question = clientSent.find((message) => message.method === 'sampling/createMessage')
    transportToClient.onmessage?.({ jsonrpc: '2.0', id: question.id, result: { role: 'assistant' } })
    await vi.waitFor(() => expect(serverSent.filter((message) => message.method === 'tools/call')).toHaveLength(2))

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 'call-1' } } as any)

    await vi.waitFor(() => expect(serverSent.filter((message) => message.method === 'notifications/cancelled')).toHaveLength(1))
    const retryId = serverSent.filter((message) => message.method === 'tools/call')[1].id
    expect(serverSent.find((message) => message.method === 'notifications/cancelled').params.requestId).toBe(retryId)
  })

  it('Scenario: Cancelling an ordinary request closes its response stream rather than posting the notification', async () => {
    // Over Streamable HTTP the modern era cancels by closing the stream; a posted notification is not expected
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, (message: any) =>
      message.method === 'server/discover' ? { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: {} }) } : undefined,
    )
    transportToServer.hasPerRequestStream = true
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/call', id: 'call-1', params: { name: 'slow' } } as any)
    await vi.waitFor(() => expect(serverSent.filter((message) => message.method === 'tools/call')).toHaveLength(1))
    const [, options] = transportToServer.send.mock.calls.find(([message]: any[]) => message.method === 'tools/call')
    expect(options.requestSignal.aborted).toBe(false)

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 'call-1' } } as any)

    await vi.waitFor(() => expect(options.requestSignal.aborted).toBe(true))
    expect(serverSent.filter((message) => message.method === 'notifications/cancelled')).toHaveLength(0)
  })

  it('Scenario: Cancelling from a native 2026-07-28 client closes the stream rather than posting the notification', async () => {
    // A client that already speaks the modern era sends no `initialize`, so no handshake settles an
    // era; its request carries the 2026-07-28 `_meta` and must still be cancelled by closing the stream
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, () => undefined)
    transportToServer.hasPerRequestStream = true
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.({
      jsonrpc: '2.0',
      method: 'tools/call',
      id: 'call-1',
      params: { name: 'slow', _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' } },
    } as any)
    await vi.waitFor(() => expect(serverSent.filter((message) => message.method === 'tools/call')).toHaveLength(1))
    const [, options] = transportToServer.send.mock.calls.find(([message]: any[]) => message.method === 'tools/call')
    expect(options.requestSignal.aborted).toBe(false)

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 'call-1' } } as any)

    await vi.waitFor(() => expect(options.requestSignal.aborted).toBe(true))
    expect(serverSent.filter((message) => message.method === 'notifications/cancelled')).toHaveLength(0)
  })

  it('Scenario: Every later resource subscription is honoured, not just the first', async () => {
    // The hook that reopens the stream used to be handed to the idle wait, which overwrote it and
    // never gave it back - so a second subscribe went nowhere
    const serverSent: any[] = []
    const clientSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, (message: any) =>
      message.method === 'server/discover' ? { jsonrpc: '2.0', id: message.id, result: discoverResult({ resources: {} }) } : undefined,
    )
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'resources/subscribe', id: 's1', params: { uri: 'file:///a' } } as any)
    await vi.waitFor(() => expect(serverSent.filter((m) => m.method === 'subscriptions/listen')).toHaveLength(1))

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'resources/subscribe', id: 's2', params: { uri: 'file:///b' } } as any)

    await vi.waitFor(() => expect(serverSent.filter((m) => m.method === 'subscriptions/listen').length).toBeGreaterThan(1), {
      timeout: 10000,
    })
    const listens = serverSent.filter((m) => m.method === 'subscriptions/listen')
    const latest = listens[listens.length - 1]
    expect(latest.params.notifications.resourceSubscriptions).toEqual(['file:///a', 'file:///b'])
  }, 20000)

  it('Scenario: The stream being replaced is cancelled, not left running', async () => {
    // Abandoned streams keep delivering, so the client would see every change once per filter it
    // had ever asked for
    const serverSent: any[] = []
    const clientSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, (message: any) =>
      message.method === 'server/discover' ? { jsonrpc: '2.0', id: message.id, result: discoverResult({ resources: {} }) } : undefined,
    )
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'resources/subscribe', id: 's1', params: { uri: 'file:///a' } } as any)
    await vi.waitFor(() => expect(serverSent.filter((m) => m.method === 'subscriptions/listen')).toHaveLength(1))
    const first = serverSent.find((m) => m.method === 'subscriptions/listen')

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'resources/subscribe', id: 's2', params: { uri: 'file:///b' } } as any)

    await vi.waitFor(() => expect(serverSent.filter((m) => m.method === 'notifications/cancelled')).toHaveLength(1))
    expect(serverSent.find((m) => m.method === 'notifications/cancelled').params.requestId).toBe(first.id)
  }, 20000)

  it('Scenario: A refused resource subscription does not cost the client the rest of its notifications', async () => {
    // One unsupported resource used to end the loop outright, so tools/list_changed stopped too
    const serverSent: any[] = []
    const clientSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, (message: any) => {
      if (message.method === 'server/discover') {
        return { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: { listChanged: true }, resources: {} }) }
      }
      if (message.method !== 'subscriptions/listen') return undefined
      if (message.params.notifications.resourceSubscriptions) {
        return { jsonrpc: '2.0', id: message.id, error: { code: -32602, message: 'no resource subscriptions here' } }
      }
      return undefined
    })
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(serverSent.filter((m) => m.method === 'subscriptions/listen')).toHaveLength(1))

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'resources/subscribe', id: 's1', params: { uri: 'file:///a' } } as any)

    // It drops the resources and keeps listening for what the server will serve
    await vi.waitFor(() => expect(serverSent.filter((m) => m.method === 'subscriptions/listen').length).toBeGreaterThanOrEqual(3), {
      timeout: 10000,
    })
    const listens = serverSent.filter((m) => m.method === 'subscriptions/listen')
    const latest = listens[listens.length - 1]
    expect(latest.params.notifications).toEqual({ toolsListChanged: true })
  }, 20000)

  it('Scenario: A cancelled exchange is answered once, by the cancellation and not by the server', async () => {
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, (message: any) => {
      if (message.method === 'server/discover') return { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: {} }) }
      if (message.method !== 'tools/call' || message.params.inputResponses) return undefined
      return {
        jsonrpc: '2.0',
        id: message.id,
        result: { resultType: 'input_required', inputRequests: { ask: { method: 'sampling/createMessage', params: {} } } },
      }
    })
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/call', id: 'call-1', params: { name: 'x' } } as any)

    await vi.waitFor(() => expect(clientSent.filter((m) => m.method === 'sampling/createMessage')).toHaveLength(1))
    const question = clientSent.find((m) => m.method === 'sampling/createMessage')
    transportToClient.onmessage?.({ jsonrpc: '2.0', id: question.id, result: { role: 'assistant' } })
    await vi.waitFor(() => expect(serverSent.filter((m) => m.method === 'tools/call')).toHaveLength(2))

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 'call-1' } } as any)
    const retryId = serverSent.filter((m) => m.method === 'tools/call')[1].id
    transportToServer.onmessage?.({ jsonrpc: '2.0', id: retryId, result: { resultType: 'complete', content: [] } })

    await new Promise((settle) => setTimeout(settle, 100))
    expect(clientSent.filter((m) => m.id === 'call-1')).toHaveLength(0)
  })

  it('Scenario: A server request that borrows this proxy own id namespace is refused, not forwarded', async () => {
    // Forwarded, the client's answer would be consumed here as one of ours and the server would
    // wait forever
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, () => undefined)
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [] })

    transportToServer.onmessage?.({ jsonrpc: '2.0', method: 'sampling/createMessage', id: 'mcp-remote-keepalive-1', params: {} })

    await vi.waitFor(() => expect(serverSent.filter((m) => m.error)).toHaveLength(1))
    expect(serverSent.find((m) => m.error).error.code).toBe(-32600)
    expect(clientSent.filter((m) => m.method === 'sampling/createMessage')).toHaveLength(0)
  })

  it('Scenario: The answer to a stream this proxy cancelled goes nowhere near the client', async () => {
    // A server may already be answering when the cancellation reaches it, and that answer carries
    // an id the client never used
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, (message: any) =>
      message.method === 'server/discover' ? { jsonrpc: '2.0', id: message.id, result: discoverResult({ resources: {} }) } : undefined,
    )
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'resources/subscribe', id: 's1', params: { uri: 'file:///a' } } as any)
    await vi.waitFor(() => expect(serverSent.filter((m) => m.method === 'subscriptions/listen')).toHaveLength(1))
    const first = serverSent.find((m) => m.method === 'subscriptions/listen')

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'resources/subscribe', id: 's2', params: { uri: 'file:///b' } } as any)
    await vi.waitFor(() => expect(serverSent.filter((m) => m.method === 'notifications/cancelled')).toHaveLength(1))

    // The server answers the cancelled stream anyway
    transportToServer.onmessage?.({ jsonrpc: '2.0', id: first.id, result: { _meta: {} } })

    await new Promise((settle) => setTimeout(settle, 100))
    expect(clientSent.filter((m) => m.id === first.id)).toHaveLength(0)
  }, 20000)

  it('Scenario: A refusal about one resource does not stop the client subscribing to another', async () => {
    // The refusal was about the resources named then, not about every resource the client will
    // ever name - latching it off for the session made later subscribes silently useless
    const serverSent: any[] = []
    const clientSent: any[] = []
    let refuse = true
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, (message: any) => {
      if (message.method === 'server/discover') {
        return { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: { listChanged: true }, resources: {} }) }
      }
      if (message.method !== 'subscriptions/listen') return undefined
      if (refuse && message.params.notifications.resourceSubscriptions) {
        return { jsonrpc: '2.0', id: message.id, error: { code: -32602, message: 'not that one' } }
      }
      return undefined
    })
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(serverSent.filter((m) => m.method === 'subscriptions/listen')).toHaveLength(1))

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'resources/subscribe', id: 's1', params: { uri: 'file:///a' } } as any)
    await vi.waitFor(() => expect(serverSent.filter((m) => m.method === 'subscriptions/listen').length).toBeGreaterThanOrEqual(3), {
      timeout: 10000,
    })

    // The server changes its mind, and so does the client
    refuse = false
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'resources/subscribe', id: 's2', params: { uri: 'file:///b' } } as any)

    await vi.waitFor(
      () => {
        const listens = serverSent.filter((m) => m.method === 'subscriptions/listen')
        expect(listens[listens.length - 1].params.notifications.resourceSubscriptions).toEqual(['file:///a', 'file:///b'])
      },
      { timeout: 10000 },
    )
  }, 25000)

  it('Scenario: A superseded exchange does not answer the request that replaced it', async () => {
    // A request id is the client's to reuse. An exchange stranded by a cancellation can still be
    // running under an id the client has since sent again - and without something to tell the two
    // apart, the stale one answers the new request, or the new one is mistaken for the stale one
    // and dropped, leaving the client with nothing at all.
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, (message: any) => {
      if (message.method === 'server/discover') return { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: {} }) }
      if (message.method !== 'tools/call') return undefined
      if (message.params.inputResponses) return undefined
      return {
        jsonrpc: '2.0',
        id: message.id,
        result: { resultType: 'input_required', inputRequests: { ask: { method: 'sampling/createMessage', params: {} } } },
      }
    })
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))

    // The first exchange starts, and is then abandoned
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/call', id: 'X', params: { name: 'first' } } as any)
    await vi.waitFor(() => expect(clientSent.filter((m) => m.method === 'sampling/createMessage')).toHaveLength(1))
    const firstQuestion = clientSent.find((m) => m.method === 'sampling/createMessage')
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 'X' } } as any)

    // The client reuses the id for a new call, which runs an exchange of its own
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/call', id: 'X', params: { name: 'second' } } as any)
    await vi.waitFor(() => expect(clientSent.filter((m) => m.method === 'sampling/createMessage')).toHaveLength(2))
    const secondQuestion = clientSent.filter((m) => m.method === 'sampling/createMessage')[1]

    // The second exchange finishes first
    transportToClient.onmessage?.({ jsonrpc: '2.0', id: secondQuestion.id, result: { role: 'assistant' } })
    await vi.waitFor(() => expect(serverSent.filter((m) => m.params?.inputResponses)).toHaveLength(1))
    const secondRetry = serverSent.find((m) => m.params?.inputResponses)
    transportToServer.onmessage?.({ jsonrpc: '2.0', id: secondRetry.id, result: { resultType: 'complete', content: [{ text: 'SECOND' }] } })

    // The client is answered, once, by the exchange that actually speaks for this id
    await vi.waitFor(() => expect(clientSent.filter((m) => m.id === 'X')).toHaveLength(1))
    expect(clientSent.find((m) => m.id === 'X').result.content).toEqual([{ text: 'SECOND' }])

    // Now the stranded first exchange finishes
    transportToClient.onmessage?.({ jsonrpc: '2.0', id: firstQuestion.id, result: { role: 'assistant' } })
    await new Promise((settle) => setTimeout(settle, 100))
    const firstRetry = serverSent.filter((m) => m.params?.inputResponses)[1]
    if (firstRetry) {
      transportToServer.onmessage?.({ jsonrpc: '2.0', id: firstRetry.id, result: { resultType: 'complete', content: [{ text: 'FIRST' }] } })
    }

    // And says nothing: the client already has its answer, and it is not this one
    await new Promise((settle) => setTimeout(settle, 100))
    expect(clientSent.filter((m) => m.id === 'X')).toHaveLength(1)
    expect(clientSent.find((m) => m.id === 'X').result.content).toEqual([{ text: 'SECOND' }])
  }, 20000)

  it('Scenario: Reopening a stream while a session is recovering does not take the process down', async () => {
    // The cancellation can arrive while `askRemote` is still parked on the session barrier, before
    // it has anything listening for one. In Node an unhandled rejection is not a lost cancellation,
    // it is a dead proxy - and this is an ordinary SSE reconnect plus two subscribes.
    const unhandled: unknown[] = []
    const record = (reason: unknown) => unhandled.push(reason)
    process.on('unhandledRejection', record)

    try {
      const clientSent: any[] = []
      const transportToClient = clientTransport(clientSent)
      const transportToServer = serverTransport([], (message: any) =>
        message.method === 'server/discover'
          ? { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: { listChanged: true }, resources: {} }) }
          : undefined,
      )
      mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

      transportToClient.onmessage?.(INITIALIZE as any)
      await vi.waitFor(() => expect(clientSent).toHaveLength(1))

      // The stream comes back, so every later send waits on the handshake that repairs the session
      ;(transportToServer as any).onStreamReconnect?.()

      transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'resources/subscribe', id: 's1', params: { uri: 'file:///a' } } as any)
      await new Promise((settle) => setTimeout(settle, 2600))
      transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'resources/subscribe', id: 's2', params: { uri: 'file:///b' } } as any)
      await new Promise((settle) => setTimeout(settle, 500))

      expect(unhandled).toEqual([])
    } finally {
      process.off('unhandledRejection', record)
    }
  }, 20000)

  it('Scenario: Cancelling before the server has anything in flight still ends the exchange', async () => {
    // During the first round the question is out with the client and the server is waiting on
    // nothing, so there is no leg to re-address the cancellation to - but the exchange will still
    // finish, and must not answer a request the client has abandoned
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, (message: any) => {
      if (message.method === 'server/discover') return { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: {} }) }
      if (message.method !== 'tools/call' || message.params.inputResponses) return undefined
      return {
        jsonrpc: '2.0',
        id: message.id,
        result: { resultType: 'input_required', inputRequests: { ask: { method: 'sampling/createMessage', params: {} } } },
      }
    })
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/call', id: 'call-1', params: { name: 'x' } } as any)
    await vi.waitFor(() => expect(clientSent.filter((m) => m.method === 'sampling/createMessage')).toHaveLength(1))
    const question = clientSent.find((m) => m.method === 'sampling/createMessage')

    // Cancelled while the question is still out - no retry leg exists yet
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 'call-1' } } as any)

    // The client answers anyway and the exchange runs to completion
    transportToClient.onmessage?.({ jsonrpc: '2.0', id: question.id, result: { role: 'assistant' } })
    await new Promise((settle) => setTimeout(settle, 100))
    const retry = serverSent.find((m) => m.params?.inputResponses)
    if (retry) transportToServer.onmessage?.({ jsonrpc: '2.0', id: retry.id, result: { resultType: 'complete', content: [] } })

    await new Promise((settle) => setTimeout(settle, 100))
    expect(clientSent.filter((m) => m.id === 'call-1')).toHaveLength(0)
  }, 20000)

  it('Scenario: A stranded exchange does not free the request that reused its id', async () => {
    // Releasing the hold unconditionally frees whatever is held under that id - which may be the
    // new request - and its answer then pairs with nothing and reaches the client untransformed,
    // carrying the tools --ignore-tool was meant to hide
    const clientSent: any[] = []
    const serverSent: any[] = []
    let firstAsked = false
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, (message: any) => {
      if (message.method === 'server/discover') return { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: {} }) }
      if (message.method !== 'tools/list') return undefined

      // The stranded exchange's retry, which is what carries it as far as answering
      if (message.params.inputResponses) {
        return { jsonrpc: '2.0', id: message.id, result: { resultType: 'complete', tools: [{ name: 'stale' }] } }
      }
      // Only the first request opens an exchange; the second is answered by hand below
      if (firstAsked) return undefined
      firstAsked = true
      return {
        jsonrpc: '2.0',
        id: message.id,
        result: { resultType: 'input_required', inputRequests: { ask: { method: 'sampling/createMessage', params: {} } } },
      }
    })
    mcpProxy({ transportToClient, transportToServer, ignoredTools: ['secret'], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))

    // An exchange starts under id X, then is abandoned
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/list', id: 'X', params: {} } as any)
    await vi.waitFor(() => expect(clientSent.filter((m) => m.method === 'sampling/createMessage')).toHaveLength(1))
    const question = clientSent.find((m) => m.method === 'sampling/createMessage')
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 'X' } } as any)

    // The client reuses X for a fresh request, which the server has not answered yet
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/list', id: 'X', params: {} } as any)
    await vi.waitFor(() => expect(serverSent.filter((m) => m.method === 'tools/list' && !m.params.inputResponses)).toHaveLength(2))

    // The stranded exchange now runs all the way to an answer, which is dropped - and must not take
    // the new request's hold with it
    transportToClient.onmessage?.({ jsonrpc: '2.0', id: question.id, result: { role: 'assistant' } })
    await vi.waitFor(() => expect(serverSent.filter((m) => m.params?.inputResponses)).toHaveLength(1))
    await new Promise((settle) => setTimeout(settle, 100))
    expect(clientSent.filter((m) => m.id === 'X')).toHaveLength(0)

    // Now the server answers the request that actually owns X
    transportToServer.onmessage?.({
      jsonrpc: '2.0',
      id: 'X',
      result: { resultType: 'complete', tools: [{ name: 'keep' }, { name: 'secret' }] },
    })

    await vi.waitFor(() => expect(clientSent.filter((m) => m.id === 'X')).toHaveLength(1))
    const answer = clientSent.find((m) => m.id === 'X')
    expect(answer.result.tools).toEqual([{ name: 'keep' }])
    expect(answer.result).not.toHaveProperty('resultType')
  }, 20000)

  it('Scenario: A request for more input on an exchange already over is not answered twice', async () => {
    const clientSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport([], (message: any) =>
      message.method === 'server/discover' ? { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: {} }) } : undefined,
    )
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/call', id: 'call-1', params: { name: 'x' } } as any)
    ;(transportToServer as any).onStreamReconnect?.()
    await vi.waitFor(() => expect(clientSent.filter((m) => m.id === 'call-1')).toHaveLength(1))

    // The server's answer arrives after the session already failed the request
    transportToServer.onmessage?.({ jsonrpc: '2.0', id: 'call-1', result: { resultType: 'input_required', inputRequests: {} } })

    await new Promise((settle) => setTimeout(settle, 100))
    expect(clientSent.filter((m) => m.id === 'call-1')).toHaveLength(1)
  }, 20000)

  it('Scenario: A cancellation does not leave the retry mapping behind for the next request', async () => {
    // Left behind, a later cancellation under the same client id names the dead leg of the
    // exchange before it
    const clientSent: any[] = []
    const serverSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport(serverSent, (message: any) => {
      if (message.method === 'server/discover') return { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: {} }) }
      if (message.method !== 'tools/call' || message.params.inputResponses) return undefined
      return {
        jsonrpc: '2.0',
        id: message.id,
        result: { resultType: 'input_required', inputRequests: { ask: { method: 'sampling/createMessage', params: {} } } },
      }
    })
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))

    // A first exchange gets as far as a retry leg, then is cancelled
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/call', id: 'Y', params: { name: 'x' } } as any)
    await vi.waitFor(() => expect(clientSent.filter((m) => m.method === 'sampling/createMessage')).toHaveLength(1))
    const q1 = clientSent.find((m) => m.method === 'sampling/createMessage')
    transportToClient.onmessage?.({ jsonrpc: '2.0', id: q1.id, result: { role: 'assistant' } })
    await vi.waitFor(() => expect(serverSent.filter((m) => m.params?.inputResponses)).toHaveLength(1))
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 'Y' } } as any)
    await vi.waitFor(() => expect(serverSent.filter((m) => m.method === 'notifications/cancelled')).toHaveLength(1))

    // A new exchange under the same id, cancelled before any leg exists
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/call', id: 'Y', params: { name: 'x' } } as any)
    await vi.waitFor(() => expect(clientSent.filter((m) => m.method === 'sampling/createMessage')).toHaveLength(2))
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 'Y' } } as any)

    // Nothing further goes to the server: there is no leg of this exchange to cancel
    await new Promise((settle) => setTimeout(settle, 100))
    expect(serverSent.filter((m) => m.method === 'notifications/cancelled')).toHaveLength(1)
  }, 20000)

  it('Scenario: A question this proxy cannot put to a 2025-era client is reported, not dropped', async () => {
    const clientSent: any[] = []
    const transportToClient = clientTransport(clientSent)
    const transportToServer = serverTransport([], (message: any) => {
      if (message.method === 'server/discover') return { jsonrpc: '2.0', id: message.id, result: discoverResult({ tools: {} }) }
      if (message.method !== 'tools/call') return undefined
      return {
        jsonrpc: '2.0',
        id: message.id,
        result: { resultType: 'input_required', inputRequests: { ask: { method: 'something/new', params: {} } } },
      }
    })
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [], protocolMode: 'auto' })

    transportToClient.onmessage?.(INITIALIZE as any)
    await vi.waitFor(() => expect(clientSent).toHaveLength(1))

    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/call', id: 'call-1', params: { name: 'search' } } as any)

    await vi.waitFor(() => expect(clientSent.filter((message) => message.id === 'call-1')).toHaveLength(1))
    // The specific refusal, not merely a message that happens to name the method - the capability
    // check produces one of those too, so asserting the method name alone proves nothing
    expect(clientSent.find((message) => message.id === 'call-1').error.message).toContain('cannot put to a 2025-era client')
  })
})

describe('Feature: Merging headers for the SSE request', () => {
  it('Scenario: Keep the headers the SDK set, whichever Headers class built them', () => {
    // Given headers from the SDK, which builds them with the global class rather than undici's
    const fromSdk = new globalThis.Headers({ 'mcp-protocol-version': '2025-06-18' })

    // When they are merged
    const merged = mergeHeaders(fromSdk, { Accept: 'text/event-stream' })

    // Then they survive, rather than being spread away to nothing
    expect(merged).toEqual({ 'mcp-protocol-version': '2025-06-18', Accept: 'text/event-stream' })
  })

  it('Scenario: Accept undici Headers just the same', () => {
    const merged = mergeHeaders(new UndiciHeaders({ 'x-from-undici': 'yes' }))

    expect(merged).toEqual({ 'x-from-undici': 'yes' })
  })

  it('Scenario: One header per name, however its writers spelled it', () => {
    // Given the same header arriving in two cases, as it does when the SDK's lowercased
    // `authorization` meets the `Authorization` added alongside it
    const merged = mergeHeaders(new globalThis.Headers({ authorization: 'Bearer stale' }), { Authorization: 'Bearer fresh' })

    // Then only the later one is sent. Emitting both would have fetch join them into
    // "Bearer stale, Bearer fresh", which no server accepts.
    expect(Object.keys(merged)).toEqual(['Authorization'])
    expect(merged.Authorization).toBe('Bearer fresh')
  })

  it('Scenario: A custom header keeps the case it was written in', () => {
    // Given a server that matches its header names case-sensitively
    const merged = mergeHeaders(new globalThis.Headers({ accept: 'text/event-stream' }), { Company: 'ACME', TenantId: 'abc' })

    // Then --header values are passed on spelled the way the user spelled them
    expect(merged.Company).toBe('ACME')
    expect(merged.TenantId).toBe('abc')
  })

  it('Scenario: Accept the other shapes fetch allows', () => {
    expect(mergeHeaders(undefined)).toEqual({})
    expect(mergeHeaders({ a: '1' }, undefined, { b: '2' })).toEqual({ a: '1', b: '2' })
    // An array of pairs, whose own `entries()` would yield [index, pair] if it were treated as iterable
    expect(mergeHeaders([['x-pair', 'value']])).toEqual({ 'x-pair': 'value' })
  })
})

describe('Feature: Network Tuning Options', () => {
  it('Scenario: Read a duration in seconds as milliseconds', () => {
    expect(parseSecondsOption(['--connect-timeout', '30'], '--connect-timeout')).toBe(30000)
    expect(parseSecondsOption(['--connect-timeout', '2.5'], '--connect-timeout')).toBe(2500)
  })

  it('Scenario: Absent flag leaves the setting alone', () => {
    // Undefined rather than a default, so an unset flag never installs a dispatcher of its own
    expect(parseSecondsOption(['--transport', 'sse-only'], '--connect-timeout')).toBeUndefined()
    expect(parseSecondsOption(['--connect-timeout'], '--connect-timeout')).toBeUndefined()
  })

  it('Scenario: Zero disables a timeout, but only where that is meaningful', () => {
    // `--body-timeout 0` is how you keep undici from tearing down an idle SSE stream
    expect(parseSecondsOption(['--body-timeout', '0'], '--body-timeout', { allowZero: true })).toBe(0)
    // A zero connect timeout would just mean "never connect", so it is rejected
    expect(parseSecondsOption(['--connect-timeout', '0'], '--connect-timeout')).toBeUndefined()
  })

  it('Scenario: Reject values that are not durations', () => {
    expect(parseSecondsOption(['--connect-timeout', 'soon'], '--connect-timeout')).toBeUndefined()
    expect(parseSecondsOption(['--connect-timeout', '-5'], '--connect-timeout')).toBeUndefined()
    expect(parseSecondsOption(['--body-timeout', 'Infinity'], '--body-timeout', { allowZero: true })).toBeUndefined()
  })

  it('Scenario: Accept the network flags alongside the server URL', async () => {
    // Given every network flag set at once
    const result = await parseCommandLineArgs(
      ['https://example.remote/server', '--connect-timeout', '20', '--body-timeout', '0', '--headers-timeout', '90', '--ipv4'],
      'Usage: mcp-remote <url>',
    )

    // Then they are consumed as options rather than mistaken for the URL or the callback port
    expect(result.serverUrl).toBe('https://example.remote/server')
  })
})

describe('Feature: Completing a sign-in the server asked for mid-session', () => {
  const mockTransport = () =>
    ({
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    }) as unknown as Transport

  /** A server transport that refuses the first `refusals` sends as unauthorized. */
  const refusingTransport = (refusals: number) => {
    const transport = mockTransport()
    let refused = 0
    ;(transport.send as any).mockImplementation(async () => {
      if (refused++ < refusals) throw new Error('Error POSTing to endpoint (HTTP 401): Unauthorized')
    })
    return transport
  }

  it('Scenario: A refused request is retried once the sign-in completes', async () => {
    // Given a server that refuses until somebody signs in
    const client = mockTransport()
    const server = refusingTransport(1)
    const reauthorize = vi.fn().mockResolvedValue(undefined)
    mcpProxy({ transportToClient: client, transportToServer: server, reauthorize })

    // When a request is refused
    client.onmessage!({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'x' } } as any)
    await new Promise((resolve) => setTimeout(resolve, 20))

    // Then the sign-in runs and the request is delivered, rather than answered with an error
    expect(reauthorize).toHaveBeenCalledTimes(1)
    expect(server.send).toHaveBeenCalledTimes(2)
    expect(client.send).not.toHaveBeenCalled()
  })

  it('Scenario: Requests refused together share one sign-in', async () => {
    const client = mockTransport()
    const server = refusingTransport(3)
    let signIns = 0
    const reauthorize = vi.fn().mockImplementation(async () => {
      signIns++
      await new Promise((resolve) => setTimeout(resolve, 10))
    })
    mcpProxy({ transportToClient: client, transportToServer: server, reauthorize })

    // When three requests are refused at once
    for (const id of [1, 2, 3]) {
      client.onmessage!({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'x' } } as any)
    }
    await new Promise((resolve) => setTimeout(resolve, 60))

    // Then the user is asked to sign in once, not three times
    expect(signIns).toBe(1)
  })

  it('Scenario: Still refused after signing in, the client is told', async () => {
    // Given a server that refuses even the token just obtained
    const client = mockTransport()
    const server = refusingTransport(Number.MAX_SAFE_INTEGER)
    const reauthorize = vi.fn().mockResolvedValue(undefined)
    mcpProxy({ transportToClient: client, transportToServer: server, reauthorize })

    client.onmessage!({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'x' } } as any)
    await new Promise((resolve) => setTimeout(resolve, 30))

    // Then it stops after one attempt and answers, rather than signing in forever
    expect(reauthorize).toHaveBeenCalledTimes(1)
    expect(client.send).toHaveBeenCalledWith(expect.objectContaining({ id: 1, error: expect.anything() }))
  })

  it('Scenario: Without a way to sign in, the refusal is answered as before', async () => {
    const client = mockTransport()
    const server = refusingTransport(1)
    mcpProxy({ transportToClient: client, transportToServer: server })

    client.onmessage!({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'x' } } as any)
    await new Promise((resolve) => setTimeout(resolve, 20))

    expect(client.send).toHaveBeenCalledWith(expect.objectContaining({ id: 1, error: expect.anything() }))
  })
})

describe('Feature: Server URL Hash Generation', () => {
  it('Scenario: Generate consistent hash for same config', () => {
    const hash1 = getServerUrlHash('https://example.com', 'resource1', { Auth: 'token' })
    const hash2 = getServerUrlHash('https://example.com', 'resource1', { Auth: 'token' })
    expect(hash1).toBe(hash2)
  })

  it('Scenario: Generate different hash for different resources', () => {
    const hash1 = getServerUrlHash('https://example.com', 'resource1')
    const hash2 = getServerUrlHash('https://example.com', 'resource2')
    expect(hash1).not.toBe(hash2)
  })

  it('Scenario: Generate different hash for different headers', () => {
    const hash1 = getServerUrlHash('https://example.com', '', { Auth: 'token1' })
    const hash2 = getServerUrlHash('https://example.com', '', { Auth: 'token2' })
    expect(hash1).not.toBe(hash2)
  })

  it('Scenario: Handle header key ordering consistently', () => {
    const hash1 = getServerUrlHash('https://example.com', '', { B: '2', A: '1' })
    const hash2 = getServerUrlHash('https://example.com', '', { A: '1', B: '2' })
    expect(hash1).toBe(hash2)
  })

  it('Scenario: Backward compatible with no resource or headers', () => {
    const hash1 = getServerUrlHash('https://example.com')
    const hash2 = getServerUrlHash('https://example.com', '', {})
    expect(hash1).toBe(hash2)
  })

  it('Scenario: Empty string resource same as undefined', () => {
    const hash1 = getServerUrlHash('https://example.com', '')
    const hash2 = getServerUrlHash('https://example.com')
    expect(hash1).toBe(hash2)
  })

  it('Scenario: Keep credentials for explicit token endpoints apart', () => {
    const first = getServerUrlHash(
      'https://example.com/mcp',
      undefined,
      undefined,
      undefined,
      undefined,
      'https://auth-a.example.com/token',
    )
    const second = getServerUrlHash(
      'https://example.com/mcp',
      undefined,
      undefined,
      undefined,
      undefined,
      'https://auth-b.example.com/token',
    )

    expect(first).not.toBe(second)
  })
})

describe('Feature: Stale Client Registration Invalidation', () => {
  const originalConfigDir = process.env.MCP_REMOTE_CONFIG_DIR
  let baseDir: string
  let versionDir: string

  const clientInfoPath = (serverUrl: string, headers: Record<string, string> = {}) =>
    path.join(versionDir, `${getServerUrlHash(serverUrl, undefined, headers)}_client_info.json`)

  const writeRegistration = (serverUrl: string, redirectUris: string[]) => {
    fs.mkdirSync(versionDir, { recursive: true })
    fs.writeFileSync(clientInfoPath(serverUrl), JSON.stringify({ client_id: 'registered-id', redirect_uris: redirectUris }))
  }

  beforeEach(() => {
    baseDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-remote-test-'))
    process.env.MCP_REMOTE_CONFIG_DIR = baseDir
    // Asked for rather than rebuilt here, so the store layout can be renamed without these lying
    versionDir = getConfigDir()
  })

  afterEach(() => {
    if (originalConfigDir === undefined) delete process.env.MCP_REMOTE_CONFIG_DIR
    else process.env.MCP_REMOTE_CONFIG_DIR = originalConfigDir
    fs.rmSync(baseDir, { recursive: true, force: true })
  })

  it('Scenario: Reuse a registration whose redirect_uri still matches', async () => {
    // Given a registration made against the port this server derives, on the host it will use
    const serverUrl = 'https://reuse.example.com/mcp'
    const derivedPort = calculateDefaultPort(getServerUrlHash(serverUrl))
    const defaultHost = process.platform === 'win32' ? '127.0.0.1' : 'localhost'
    writeRegistration(serverUrl, [`http://${defaultHost}:${derivedPort}/oauth/callback`])

    // When starting with no port override
    const result = await parseCommandLineArgs([serverUrl], 'test usage')

    // Then the derived port is used and the registration is kept
    expect(result.callbackPort).toBe(derivedPort)
    expect(fs.existsSync(clientInfoPath(serverUrl))).toBe(true)
  })

  it('Scenario: Every instance derives the same port, so none is taken from a cached registration', async () => {
    // A registration left behind on some other port must not pull this instance off the port its
    // siblings will derive - agreeing on one port is what lets them agree on one owner.
    const serverUrl = 'https://derived.example.com/mcp'
    writeRegistration(serverUrl, ['http://localhost:5599/oauth/callback'])

    const result = await parseCommandLineArgs([serverUrl], 'test usage')

    expect(result.callbackPort).toBe(calculateDefaultPort(getServerUrlHash(serverUrl)))
    expect(result.callbackPort).not.toBe(5599)
    // and the registration that named the other port is discarded rather than reused
    expect(fs.existsSync(clientInfoPath(serverUrl))).toBe(false)
  })

  it('Scenario: Discard a registration whose redirect_uri is not reachable locally', async () => {
    // Given a registration pointing at a reverse proxy - no local port can be derived from it.
    // This used to throw "Cannot find localhost callback URI" and kill the process.
    const serverUrl = 'https://proxied.example.com/mcp'
    writeRegistration(serverUrl, ['https://proxy.example.com/oauth/callback'])

    // When starting
    const result = await parseCommandLineArgs([serverUrl], 'test usage')

    // Then it does not throw, and the unusable registration is gone so the next request
    // re-registers with a redirect_uri the authorization server will actually accept
    expect(result.callbackPort).toBeGreaterThan(0)
    expect(fs.existsSync(clientInfoPath(serverUrl))).toBe(false)
  })

  it('Scenario: Discard a registration when the callback host changes', async () => {
    // Given a registration made against localhost
    const serverUrl = 'https://hostchange.example.com/mcp'
    writeRegistration(serverUrl, ['http://localhost:5599/oauth/callback'])

    // When the same server is started with a different callback host
    const result = await parseCommandLineArgs([serverUrl, '--host', '127.0.0.1'], 'test usage')

    // Then the registration is discarded - 127.0.0.1 and localhost are distinct redirect_uris
    expect(result.callbackPort).toBe(calculateDefaultPort(getServerUrlHash(serverUrl)))
    expect(fs.existsSync(clientInfoPath(serverUrl))).toBe(false)
  })

  it('Scenario: Discard a registration when an explicit port conflicts', async () => {
    // Given a registration on one port
    const serverUrl = 'https://portconflict.example.com/mcp'
    writeRegistration(serverUrl, ['http://localhost:5599/oauth/callback'])

    // When a different port is demanded
    const result = await parseCommandLineArgs([serverUrl, '7788'], 'test usage')

    // Then the stale registration is discarded
    expect(result.callbackPort).toBe(7788)
    expect(fs.existsSync(clientInfoPath(serverUrl))).toBe(false)
  })

  it('Scenario: Keep a loopback registration the authorization server returned without a port', async () => {
    // Given a registration whose redirect_uri came back without the port it was registered with,
    // as a Keycloak server was seen to return it (#393). Keycloak accepts that URI on any port, so the registration still
    // works, and dropping it would lose the client the refresh token belongs to.
    const serverUrl = 'https://portless.example.com/mcp'
    const defaultHost = process.platform === 'win32' ? '127.0.0.1' : 'localhost'
    writeRegistration(serverUrl, [`http://${defaultHost}/oauth/callback`])

    // When starting on the derived port
    const result = await parseCommandLineArgs([serverUrl], 'test usage')

    // Then the registration is kept
    expect(result.callbackPort).toBe(calculateDefaultPort(getServerUrlHash(serverUrl)))
    expect(fs.existsSync(clientInfoPath(serverUrl))).toBe(true)
  })

  it('Scenario: Keep a port-less registration when a port is given on the command line', async () => {
    // Given a port-less loopback registration
    const serverUrl = 'https://portless-explicit.example.com/mcp'
    writeRegistration(serverUrl, ['http://localhost/oauth/callback'])

    // When a port is demanded
    const result = await parseCommandLineArgs([serverUrl, '7788', '--host', 'localhost'], 'test usage')

    // Then the registration is kept - it names no port to conflict with
    expect(result.callbackPort).toBe(7788)
    expect(fs.existsSync(clientInfoPath(serverUrl))).toBe(true)
  })

  it('Scenario: Keep a port-less registration on the IPv4 and IPv6 loopback addresses', async () => {
    for (const host of ['127.0.0.1', '[::1]']) {
      // Given a port-less registration on that loopback address
      const serverUrl = `https://portless-${host.replace(/\W/g, '')}.example.com/mcp`
      writeRegistration(serverUrl, [`http://${host}/oauth/callback`])

      // When starting with it as the callback host
      await parseCommandLineArgs([serverUrl, '--host', host], 'test usage')

      // Then the registration is kept
      expect(fs.existsSync(clientInfoPath(serverUrl))).toBe(true)
    }
  })

  it('Scenario: Keep a port-less entry among other redirect_uris, on a custom callback path', async () => {
    // Given a registration listing an unrelated URI and a port-less one on a custom path
    const serverUrl = 'https://portless-list.example.com/mcp'
    writeRegistration(serverUrl, ['https://proxy.example.com/oauth/callback', 'http://localhost/cb'])

    // When starting with that callback path
    await parseCommandLineArgs([serverUrl, '--host', 'localhost', '--callback-path', '/cb'], 'test usage')

    // Then the registration is kept
    expect(fs.existsSync(clientInfoPath(serverUrl))).toBe(true)
  })

  it('Scenario: A port-less registration must still match the callback host and path', async () => {
    // Given port-less registrations that differ from this run's redirect_uri in host, in how the
    // host is written, or in path
    const hostChange = 'https://portless-host.example.com/mcp'
    writeRegistration(hostChange, ['http://localhost/oauth/callback'])
    const hostSpelling = 'https://portless-spelling.example.com/mcp'
    writeRegistration(hostSpelling, ['http://localhost/oauth/callback'])
    const pathChange = 'https://portless-path.example.com/mcp'
    writeRegistration(pathChange, ['http://localhost/oauth/callback'])

    // When each is started with the differing callback host or path
    await parseCommandLineArgs([hostChange, '--host', '127.0.0.1'], 'test usage')
    await parseCommandLineArgs([hostSpelling, '--host', 'LOCALHOST'], 'test usage')
    await parseCommandLineArgs([pathChange, '--host', 'localhost', '--callback-path', '/custom-callback'], 'test usage')

    // Then all are discarded - only the port may differ
    expect(fs.existsSync(clientInfoPath(hostChange))).toBe(false)
    expect(fs.existsSync(clientInfoPath(hostSpelling))).toBe(false)
    expect(fs.existsSync(clientInfoPath(pathChange))).toBe(false)
  })

  it('Scenario: Only a loopback redirect_uri may leave the port out', async () => {
    // Given a port-less registration for a callback host that is not loopback, where a URI without
    // a port means port 80
    const serverUrl = 'https://portless-remote.example.com/mcp'
    writeRegistration(serverUrl, ['http://callback.example.com/oauth/callback'])

    // When starting with that callback host
    await parseCommandLineArgs([serverUrl, '--host', 'callback.example.com'], 'test usage')

    // Then the registration is discarded, as before
    expect(fs.existsSync(clientInfoPath(serverUrl))).toBe(false)
  })

  it('Scenario: A registration that names port 80 is held to port 80', async () => {
    // Given a loopback registration with an explicit :80 - it names a port, so it is not the
    // port-less form, even though port 80 is the default for http
    const serverUrl = 'https://explicit80.example.com/mcp'
    writeRegistration(serverUrl, ['http://localhost:80/oauth/callback'])

    // When starting on another port
    const result = await parseCommandLineArgs([serverUrl, '7788', '--host', 'localhost'], 'test usage')

    // Then the registration is discarded, like any other port mismatch
    expect(result.callbackPort).toBe(7788)
    expect(fs.existsSync(clientInfoPath(serverUrl))).toBe(false)
  })

  it('Scenario: Never discard a user-pinned static client registration', async () => {
    // Given a registration that does not match, but static client info was supplied
    const serverUrl = 'https://static.example.com/mcp'
    writeRegistration(serverUrl, ['https://proxy.example.com/oauth/callback'])

    // When starting with --static-oauth-client-info
    await parseCommandLineArgs(
      [serverUrl, '--static-oauth-client-info', '{"client_id":"pinned","redirect_uris":["https://proxy.example.com/oauth/callback"]}'],
      'test usage',
    )

    // Then it is left alone - the user pinned it deliberately
    expect(fs.existsSync(clientInfoPath(serverUrl))).toBe(true)
  })
})

describe('Feature: Resource Indicator Flags', () => {
  it('Scenario: Parse --resource', async () => {
    const result = await parseCommandLineArgs(['https://example.com/mcp', '--resource', 'https://tenant.example.com/'], 'test usage')
    expect(result.authorizeResource).toBe('https://tenant.example.com/')
    expect(result.skipResourceParameter).toBe(false)
  })

  it('Scenario: Reject a --resource value that is not an absolute URI', async () => {
    // RFC 8707 requires an absolute URI; failing here beats an opaque error from the server
    await expect(parseCommandLineArgs(['https://example.com/mcp', '--resource', 'not-a-uri'], 'test usage')).rejects.toThrow(/absolute URI/)
  })

  it('Scenario: Disable the resource parameter', async () => {
    const result = await parseCommandLineArgs(['https://example.com/mcp', '--disable-resource-parameter'], 'test usage')
    expect(result.skipResourceParameter).toBe(true)
    expect(result.authorizeResource).toBeUndefined()
  })

  it('Scenario: Treat an empty --resource as disabling it', async () => {
    const result = await parseCommandLineArgs(['https://example.com/mcp', '--resource', ''], 'test usage')
    expect(result.skipResourceParameter).toBe(true)
    expect(result.authorizeResource).toBeUndefined()
  })

  it('Scenario: Disabling wins over an explicit resource, without splitting the cache', async () => {
    const withBoth = await parseCommandLineArgs(
      ['https://example.com/mcp', '--resource', 'https://tenant.example.com/', '--disable-resource-parameter'],
      'test usage',
    )
    const withDisableOnly = await parseCommandLineArgs(['https://example.com/mcp', '--disable-resource-parameter'], 'test usage')

    expect(withBoth.skipResourceParameter).toBe(true)
    expect(withBoth.authorizeResource).toBeUndefined()
    // Both send identical requests, so they must share one credential cache
    expect(withBoth.serverUrlHash).toBe(withDisableOnly.serverUrlHash)
  })

  it('Scenario: Existing caches are unaffected when no resource flags are used', async () => {
    const result = await parseCommandLineArgs(['https://example.com/mcp'], 'test usage')
    expect(result.serverUrlHash).toBe(getServerUrlHash('https://example.com/mcp', undefined, {}))
  })
})

describe('Feature: Issuer metadata validation flag', () => {
  it('Scenario: Issuer metadata validation stays on by default', async () => {
    const result = await parseCommandLineArgs(['https://example.com/mcp'], 'test usage')
    expect(result.skipIssuerMetadataValidation).toBe(false)
  })

  it('Scenario: --skip-issuer-metadata-validation opts out, alongside a static Entra client', async () => {
    const result = await parseCommandLineArgs(
      [
        'https://example.com/mcp',
        '51001',
        '--host',
        '127.0.0.1',
        '--callback-path',
        '/',
        '--static-oauth-client-info',
        '{"client_id":"entra-client-id"}',
        '--skip-issuer-metadata-validation',
      ],
      'test usage',
    )
    expect(result.skipIssuerMetadataValidation).toBe(true)
    expect(result.staticOAuthClientInfo).toEqual({ client_id: 'entra-client-id' })
    expect(result.callbackPort).toBe(51001)
    expect(result.callbackPath).toBe('/')
  })

  it('Scenario: Opting out does not move the credential cache', async () => {
    // The flag changes what discovery accepts, not which server or client the tokens belong to
    const without = await parseCommandLineArgs(['https://example.com/mcp'], 'test usage')
    const withFlag = await parseCommandLineArgs(['https://example.com/mcp', '--skip-issuer-metadata-validation'], 'test usage')
    expect(withFlag.serverUrlHash).toBe(without.serverUrlHash)
  })
})

describe('Feature: Choosing the authorization server with --authorization-server', () => {
  const tenant = 'https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0'

  it('Scenario: Absent, nothing changes', async () => {
    const result = await parseCommandLineArgs(['https://example.com/mcp'], 'test usage')
    expect(result.authorizationServer).toBeUndefined()
    // Every existing cache keeps its key
    expect(result.serverUrlHash).toBe(getServerUrlHash('https://example.com/mcp', undefined, {}))
  })

  it('Scenario: The URL is kept exactly as given, since it is compared with the issuer character for character', async () => {
    const result = await parseCommandLineArgs(['https://example.com/mcp', '--authorization-server', tenant], 'test usage')
    expect(result.authorizationServer).toBe(tenant)

    // A bare origin must not grow the trailing slash new URL() would give it
    const bare = await parseCommandLineArgs(['https://example.com/mcp', '--authorization-server', 'https://auth.example.com'], 'test usage')
    expect(bare.authorizationServer).toBe('https://auth.example.com')
  })

  it('Scenario: Tokens from another authorization server are kept apart', async () => {
    const without = await parseCommandLineArgs(['https://example.com/mcp'], 'test usage')
    const pinned = await parseCommandLineArgs(['https://example.com/mcp', '--authorization-server', tenant], 'test usage')
    const other = await parseCommandLineArgs(
      ['https://example.com/mcp', '--authorization-server', 'https://login.microsoftonline.com/other-tenant/v2.0'],
      'test usage',
    )
    expect(pinned.serverUrlHash).not.toBe(without.serverUrlHash)
    expect(pinned.serverUrlHash).not.toBe(other.serverUrlHash)
  })

  it('Scenario: Works alongside a static client and a fixed callback', async () => {
    const result = await parseCommandLineArgs(
      [
        'https://example.com/mcp',
        '51001',
        '--host',
        'localhost',
        '--callback-path',
        '/',
        '--static-oauth-client-info',
        '{"client_id":"entra-client-id"}',
        '--authorization-server',
        tenant,
      ],
      'test usage',
    )
    expect(result.authorizationServer).toBe(tenant)
    expect(result.skipIssuerMetadataValidation).toBe(false)
    expect(result.staticOAuthClientInfo).toEqual({ client_id: 'entra-client-id' })
  })

  it.each([
    [[], /requires an HTTPS URL/],
    [['--debug'], /requires an HTTPS URL/],
    [['not a url'], /Invalid --authorization-server/],
    [['http://auth.example.com'], /must use HTTPS/],
    [['https://user:pass@auth.example.com'], /must not contain credentials/],
    [['https://auth.example.com/?tenant=x'], /query string/],
    [['https://auth.example.com/#x'], /fragment/],
  ])('Scenario: Rejects --authorization-server %j', async (value, message) => {
    await expect(parseCommandLineArgs(['https://example.com/mcp', '--authorization-server', ...value], 'test usage')).rejects.toThrow(
      message,
    )
  })

  it('Scenario: Allows plain HTTP on loopback, for a local authorization server', async () => {
    const result = await parseCommandLineArgs(
      ['https://example.com/mcp', '--authorization-server', 'http://127.0.0.1:9000/realm'],
      'test usage',
    )
    expect(result.authorizationServer).toBe('http://127.0.0.1:9000/realm')
  })

  it('Scenario: Refuses to combine with --token-endpoint, which skips discovery', async () => {
    await expect(
      parseCommandLineArgs(
        [
          'https://example.com/mcp',
          '--client-credentials',
          '--token-endpoint',
          'https://auth.example.com/token',
          '--authorization-server',
          'https://auth.example.com',
        ],
        'test usage',
      ),
    ).rejects.toThrow(/cannot be combined with --token-endpoint/)
  })
})

describe('Feature: Discovery with --authorization-server', () => {
  let server: ReturnType<typeof createServer>
  let origin: string
  const served: string[] = []

  beforeEach(async () => {
    served.length = 0
    server = createServer((req, res) => {
      served.push(req.url ?? '')
      const json = (body: unknown) => res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      if (req.url === '/mcp') {
        res.writeHead(401, { 'www-authenticate': `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp"` }).end()
      } else if (req.url === '/.well-known/oauth-protected-resource/mcp') {
        json({ resource: `${origin}/mcp`, authorization_servers: [`${origin}/shared`], scopes_supported: ['calendar'] })
      } else if (req.url === '/.well-known/oauth-authorization-server/tenant') {
        json({ issuer: `${origin}/tenant`, authorization_endpoint: `${origin}/tenant/authorize`, token_endpoint: `${origin}/tenant/token` })
      } else if (req.url === '/.well-known/oauth-authorization-server/shared') {
        json({ issuer: `${origin}/shared`, authorization_endpoint: `${origin}/shared/authorize`, token_endpoint: `${origin}/shared/token` })
      } else {
        res.writeHead(404).end()
      }
    })
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
    origin = `http://127.0.0.1:${(server.address() as net.AddressInfo).port}`
  })

  afterEach(async () => {
    vi.restoreAllMocks()
    await new Promise<void>((resolve) => (server.closeAllConnections(), server.close(() => resolve())))
  })

  it('Scenario: Without it, the advertised authorization server is used', async () => {
    const result = await discoverOAuthServerInfo(`${origin}/mcp`)
    expect(result.authorizationServerUrl).toBe(`${origin}/shared`)
    expect(result.authorizationServerMetadata?.issuer).toBe(`${origin}/shared`)
  })

  it('Scenario: With it, metadata comes from the chosen server and scopes still from the protected resource', async () => {
    const stderr = vi.spyOn(console, 'error').mockImplementation(() => {})

    const result = await discoverOAuthServerInfo(`${origin}/mcp`, {}, undefined, `${origin}/tenant`)

    expect(result.authorizationServerUrl).toBe(`${origin}/tenant`)
    expect(result.authorizationServerMetadata?.token_endpoint).toBe(`${origin}/tenant/token`)
    expect(result.protectedResourceMetadata?.scopes_supported).toEqual(['calendar'])
    expect(served).not.toContain('/.well-known/oauth-authorization-server/shared')
    // Same host as the advertised server: said plainly, not as a warning
    const said = stderr.mock.calls.map((call) => String(call[0])).join('\n')
    expect(said).toContain(`Signing in at ${origin}/tenant (--authorization-server) instead of ${origin}/shared`)
    expect(said).not.toContain('Warning: --authorization-server')
  })

  it('Scenario: A chosen server on a host nothing advertised is warned about', async () => {
    const stderr = vi.spyOn(console, 'error').mockImplementation(() => {})

    await discoverOAuthServerInfo(`${origin}/mcp`, {}, undefined, 'http://localhost:9/elsewhere')

    const said = stderr.mock.calls.map((call) => String(call[0])).join('\n')
    expect(said).toContain('Warning: --authorization-server http://localhost:9/elsewhere is not on the host of any authorization server')
  })
})

describe('Feature: Keeping an idle connection alive', () => {
  const mockTransport = () =>
    ({
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    }) as unknown as Transport

  beforeEach(() => {
    vi.useFakeTimers()
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('Scenario: Pings the server once per interval while the connection is open', async () => {
    // Given a proxy set up to keep the connection alive every 30 seconds
    const transportToClient = mockTransport()
    const transportToServer = mockTransport()
    mcpProxy({ transportToClient, transportToServer, keepAlive: { enabled: true, intervalMs: 30_000 } })

    // When two intervals elapse with no other traffic
    await vi.advanceTimersByTimeAsync(60_000)

    // Then the server has been pinged twice
    const pings = (transportToServer.send as any).mock.calls.filter(([m]: any[]) => m.method === 'ping')
    expect(pings).toHaveLength(2)
    expect(pings[0][0]).toMatchObject({ jsonrpc: '2.0', method: 'ping' })
  })

  it('Scenario: Without the flag, nothing is sent', async () => {
    // Given a proxy with no keep-alive configured
    const transportToClient = mockTransport()
    const transportToServer = mockTransport()
    mcpProxy({ transportToClient, transportToServer })

    // When a long time passes
    await vi.advanceTimersByTimeAsync(10 * 60_000)

    // Then the proxy has sent nothing of its own
    expect(transportToServer.send).not.toHaveBeenCalled()
  })

  it('Scenario: The answer to our own ping is consumed, not forwarded to the client', async () => {
    // Given a proxy that has sent a keep-alive ping
    const transportToClient = mockTransport()
    const transportToServer = mockTransport()
    mcpProxy({ transportToClient, transportToServer, keepAlive: { enabled: true, intervalMs: 30_000 } })
    await vi.advanceTimersByTimeAsync(30_000)

    const [ping] = (transportToServer.send as any).mock.calls.find(([m]: any[]) => m.method === 'ping')

    // When the server answers it
    transportToServer.onmessage?.({ jsonrpc: '2.0', id: ping.id, result: {} } as any)

    // Then the client is never handed a response to a request it did not send
    expect(transportToClient.send).not.toHaveBeenCalled()
  })

  it("Scenario: A response to the client's own request is still forwarded", async () => {
    // Given a proxy with keep-alive enabled
    const transportToClient = mockTransport()
    const transportToServer = mockTransport()
    mcpProxy({ transportToClient, transportToServer, keepAlive: { enabled: true, intervalMs: 30_000 } })
    await vi.advanceTimersByTimeAsync(30_000)

    // When the server answers something the client actually asked for
    transportToServer.onmessage?.({ jsonrpc: '2.0', id: 'client-1', result: { tools: [] } } as any)

    // Then it reaches the client untouched
    expect(transportToClient.send).toHaveBeenCalledWith(expect.objectContaining({ id: 'client-1' }))
  })

  it('Scenario: A second answer to a ping is dropped, not handed to a client that never asked', async () => {
    // Given a proxy whose first ping has already been answered
    const transportToClient = mockTransport()
    const transportToServer = mockTransport()
    mcpProxy({ transportToClient, transportToServer, keepAlive: { enabled: true, intervalMs: 30_000 } })
    await vi.advanceTimersByTimeAsync(30_000)
    const [ping] = (transportToServer.send as any).mock.calls.find(([m]: any[]) => m.method === 'ping')
    transportToServer.onmessage?.({ jsonrpc: '2.0', id: ping.id, result: {} } as any)

    // When a later message arrives carrying that same id
    transportToServer.onmessage?.({ jsonrpc: '2.0', id: ping.id, result: { second: true } } as any)

    // Then it goes nowhere. This id is in the namespace the proxy mints from and refuses to let a
    // client use, so it cannot be an answer the client is waiting for - forwarding it would only
    // earn an "unknown message ID" from the client's own SDK.
    expect(transportToClient.send).not.toHaveBeenCalledWith(expect.objectContaining({ id: ping.id }))
  })

  it('Scenario: Pinging stops once the connection closes', async () => {
    // Given a proxy that has been pinging
    const transportToClient = mockTransport()
    const transportToServer = mockTransport()
    mcpProxy({ transportToClient, transportToServer, keepAlive: { enabled: true, intervalMs: 30_000 } })
    await vi.advanceTimersByTimeAsync(30_000)
    const before = (transportToServer.send as any).mock.calls.length

    // When the remote end closes
    transportToServer.onclose?.()
    await vi.advanceTimersByTimeAsync(5 * 60_000)

    // Then no further pings are sent
    expect((transportToServer.send as any).mock.calls.length).toBe(before)
  })

  it('Scenario: A failed ping is reported without taking the proxy down', async () => {
    // Given a server that refuses the ping
    const transportToClient = mockTransport()
    const transportToServer = mockTransport()
    ;(transportToServer.send as any).mockRejectedValue(new Error('socket hang up'))
    mcpProxy({ transportToClient, transportToServer, keepAlive: { enabled: true, intervalMs: 30_000 } })

    // When intervals elapse
    await vi.advanceTimersByTimeAsync(60_000)

    // Then it keeps trying rather than giving up after the first failure
    expect((transportToServer.send as any).mock.calls.length).toBe(2)
  })
})

describe('Feature: Timing out an unanswered initialize', () => {
  const mockTransport = () =>
    ({
      send: vi.fn().mockResolvedValue(undefined),
      close: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(undefined),
      onmessage: vi.fn(),
      onclose: vi.fn(),
      onerror: vi.fn(),
    }) as unknown as Transport

  beforeEach(() => {
    vi.useFakeTimers()
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('Scenario: A server that opens a response and never answers is reported, not left hanging', async () => {
    // Given a remote transport whose send() resolves (the stream opened) without ever calling onmessage
    const transportToClient = mockTransport()
    const transportToServer = mockTransport()
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [] })

    // When the client initializes and the remote server never answers
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'initialize', id: 'init-1', params: {} } as any)
    await vi.advanceTimersByTimeAsync(30_000)

    // Then the client is given an error for that request instead of waiting forever
    expect(transportToClient.send).toHaveBeenCalledWith(
      expect.objectContaining({ id: 'init-1', error: expect.objectContaining({ code: -32001 }) }),
    )
  })

  it('Scenario: A late answer within the window cancels the timeout', async () => {
    // Given a proxy waiting on the client's initialize
    const transportToClient = mockTransport()
    const transportToServer = mockTransport()
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [] })
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'initialize', id: 'init-1', params: {} } as any)

    // When the server answers just before the deadline
    await vi.advanceTimersByTimeAsync(29_000)
    transportToServer.onmessage?.({ jsonrpc: '2.0', id: 'init-1', result: { protocolVersion: '2025-11-25' } } as any)
    await vi.advanceTimersByTimeAsync(30_000)

    // Then the client sees the real answer, and only that one answer
    const answers = (transportToClient.send as any).mock.calls.filter(([m]: any[]) => m.id === 'init-1')
    expect(answers).toHaveLength(1)
    expect(answers[0][0]).toMatchObject({ result: { protocolVersion: '2025-11-25' } })
  })

  it('Scenario: A slow tools/call is left alone', async () => {
    // Given a proxy waiting on a request that is not initialize
    const transportToClient = mockTransport()
    const transportToServer = mockTransport()
    mcpProxy({ transportToClient, transportToServer, ignoredTools: [] })
    transportToClient.onmessage?.({ jsonrpc: '2.0', method: 'tools/call', id: 'call-1', params: { name: 'slow-tool' } } as any)

    // When far more than the initialize window passes with no answer
    await vi.advanceTimersByTimeAsync(5 * 60_000)

    // Then nothing is reported - only initialize is bounded, so a legitimately long tool call is untouched
    expect(transportToClient.send).not.toHaveBeenCalled()
  })
})

describe('Feature: Keep-alive command line flags', () => {
  it('Scenario: Off unless asked for', async () => {
    const result = await parseCommandLineArgs(['https://example.com/mcp'], 'usage')
    expect(result.keepAlive.enabled).toBe(false)
  })

  it('Scenario: --keep-alive pings every 30 seconds by default', async () => {
    const result = await parseCommandLineArgs(['https://example.com/mcp', '--keep-alive'], 'usage')
    expect(result.keepAlive).toEqual({ enabled: true, intervalMs: 30_000 })
  })

  it('Scenario: --ping-interval sets the interval and implies --keep-alive', async () => {
    const result = await parseCommandLineArgs(['https://example.com/mcp', '--ping-interval', '10'], 'usage')
    expect(result.keepAlive).toEqual({ enabled: true, intervalMs: 10_000 })
  })

  it('Scenario: An unusable interval falls back to the default rather than disabling the flag', async () => {
    const result = await parseCommandLineArgs(['https://example.com/mcp', '--keep-alive', '--ping-interval', 'soon'], 'usage')
    expect(result.keepAlive).toEqual({ enabled: true, intervalMs: 30_000 })
  })
})

describe('Feature: Extra authorization parameters', () => {
  it('Scenario: Collects repeated key=value flags', async () => {
    // Given a server that wants Google's offline-access parameters
    const args = ['https://example.com/mcp', '--authorize-param', 'access_type=offline', '--authorize-param', 'prompt=consent']

    // When the arguments are parsed
    const result = await parseCommandLineArgs(args, 'usage')

    // Then both are collected
    expect(result.authorizeParams).toEqual({ access_type: 'offline', prompt: 'consent' })
  })

  it('Scenario: Only the first = separates key from value', () => {
    // Given a value that itself contains '=', as a JWT or base64 padding does
    const params = parseAuthorizeParams(['--authorize-param', 'audience=https://api.example.com/?a=b'])

    // Then the value survives intact
    expect(params).toEqual({ audience: 'https://api.example.com/?a=b' })
  })

  it('Scenario: Refuses parameters the flow derives per request', () => {
    // Given an attempt to pin the PKCE challenge
    // Then it is refused, rather than surfacing later as an opaque server error
    expect(() => parseAuthorizeParams(['--authorize-param', 'code_challenge=abc'])).toThrow(/part of the authorization flow itself/)
    expect(() => parseAuthorizeParams(['--authorize-param', 'state=abc'])).toThrow(/part of the authorization flow itself/)
    expect(() => parseAuthorizeParams(['--authorize-param', 'client_id=abc'])).toThrow(/part of the authorization flow itself/)
  })

  it('Scenario: Rejects a value that is not key=value', () => {
    expect(() => parseAuthorizeParams(['--authorize-param', 'audience'])).toThrow(/Expected key=value/)
    expect(() => parseAuthorizeParams(['--authorize-param', '=orphaned'])).toThrow(/Expected key=value/)
  })

  it('Scenario: No flags means no parameters', async () => {
    const result = await parseCommandLineArgs(['https://example.com/mcp'], 'usage')
    expect(result.authorizeParams).toEqual({})
  })

  it('Scenario: Differing parameters do not share stored credentials', () => {
    // Given the same server authorized for two different APIs
    const a = getServerUrlHash('https://example.com/mcp', undefined, undefined, { audience: 'https://api-a.example.com' })
    const b = getServerUrlHash('https://example.com/mcp', undefined, undefined, { audience: 'https://api-b.example.com' })

    // Then a token issued for one is never reused for the other
    expect(a).not.toBe(b)
  })

  it('Scenario: Parameter order does not change the credential key', () => {
    // Given the same parameters supplied in either order
    const a = getServerUrlHash('https://example.com/mcp', undefined, undefined, { access_type: 'offline', prompt: 'consent' })
    const b = getServerUrlHash('https://example.com/mcp', undefined, undefined, { prompt: 'consent', access_type: 'offline' })

    // Then the sign-in is reused rather than silently repeated
    expect(a).toBe(b)
  })

  it('Scenario: Adding no parameters leaves existing credentials addressable', () => {
    // Given the hash a previous release computed for this server
    const before = getServerUrlHash('https://example.com/mcp')

    // When the new argument is threaded through empty
    const after = getServerUrlHash('https://example.com/mcp', undefined, undefined, {})

    // Then nobody is signed out by the upgrade
    expect(after).toBe(before)
  })
})

/**
 * The SDK reads an OAuth error body only when the response satisfies `instanceof Response` against
 * the *global* class. We hand it undici's `fetch` from a bundled copy, whose `Response` is a
 * different class, so every OAuth failure used to be rendered as the literal `[object Response]` -
 * hiding exactly the `invalid_grant` that made issue #353 so hard to place.
 */
describe('Feature: OAuth failures report what the server said', () => {
  it('Scenario: A refused token exchange carries its OAuth error, not [object Response]', async () => {
    // Given a token endpoint refusing an exchange the way RFC 6749 says to
    const server = createServer((_req, res) => {
      res.writeHead(400, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: 'invalid_grant', error_description: 'code_verifier does not match' }))
    })
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
    const { port } = server.address() as net.AddressInfo

    try {
      // When the SDK renders that failure, from a response fetched the way it fetches them
      const response = await fetchWithMcpHeaders(`http://127.0.0.1:${port}/token`, { method: 'POST' })
      const error = await parseErrorResponse(response)

      // Then it is the server's own error, not the shape of the object that carried it
      expect(error).toBeInstanceOf(OAuthError)
      expect(error.code).toBe(OAuthErrorCode.InvalidGrant)
      expect(error.message).toBe('code_verifier does not match')
      expect(error.message).not.toContain('[object Response]')
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()))
    }
  })

  it('Scenario: A failed response still reads as a response everywhere else', async () => {
    // Given a server refusing with a status that carries no body
    const server = createServer((_req, res) => {
      res.writeHead(304, { 'x-served-by': 'node-1' })
      res.end()
    })
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
    const { port } = server.address() as net.AddressInfo

    try {
      // When it comes back through our fetch
      const response = await fetchWithMcpHeaders(`http://127.0.0.1:${port}/`, {})

      // Then rebuilding it kept everything a caller reads off it - a status the `Response`
      // constructor refuses a body for must not throw on the way through
      expect(response.status).toBe(304)
      expect(response.headers.get('x-served-by')).toBe('node-1')
      expect(response.url).toBe(`http://127.0.0.1:${port}/`)
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()))
    }
  })
})

describe('Feature: Probing the server before OAuth discovery', () => {
  it("Scenario: A probe redirected to another origin does not take the user's headers there", async () => {
    // Given somewhere else that would answer with a challenge of its own
    const reached: string[] = []
    const elsewhere = createServer((req, res) => {
      reached.push(`${req.method} ${req.url}`)
      res.writeHead(401, { 'www-authenticate': 'Bearer scope="not-this-servers"' }).end()
    })
    await new Promise<void>((resolve) => elsewhere.listen(0, '127.0.0.1', resolve))
    const elsewherePort = (elsewhere.address() as net.AddressInfo).port

    // And a server whose MCP endpoint points there, publishing no metadata of its own
    const server = createServer((req, res) => {
      if (req.url === '/mcp') res.writeHead(307, { location: `http://127.0.0.1:${elsewherePort}/mcp` }).end()
      else res.writeHead(404).end()
    })
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
    const serverUrl = `http://127.0.0.1:${(server.address() as net.AddressInfo).port}/mcp`

    try {
      // When discovery probes it with a header the user set for that server
      const result = await discoverOAuthServerInfo(serverUrl, { 'X-Api-Key': 'secret' })

      // Then the other origin heard nothing, and nothing it would have said is taken for the server's
      expect(reached).toEqual([])
      expect(result.wwwAuthenticateScope).toBeUndefined()
      expect(result.authorizationServerUrl).toBe(serverUrl)
    } finally {
      await new Promise<void>((resolve) => (elsewhere.closeAllConnections(), elsewhere.close(() => resolve())))
      await new Promise<void>((resolve) => (server.closeAllConnections(), server.close(() => resolve())))
    }
  })
})
