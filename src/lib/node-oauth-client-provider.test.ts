import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { createHash } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { NodeOAuthClientProvider, OAuthTokensWithExpiresAtSchema } from './node-oauth-client-provider'
import * as mcpAuthConfig from './mcp-auth-config'
import type { OAuthProviderOptions } from './types'
import type { AuthorizationServerMetadata } from './authorization-server-metadata'
import { log } from './utils'
import { authorizeWithDeviceCode, DEVICE_CODE_GRANT_TYPE } from './device-authorization'
import { auth, OAuthError, refreshAuthorization } from '@modelcontextprotocol/client'

vi.mock('./mcp-auth-config')
vi.mock('./authorization-server-metadata', () => ({
  fetchAuthorizationServerMetadata: vi.fn().mockResolvedValue(undefined),
}))
vi.mock('./utils', () => ({
  getServerUrlHash: () => 'test-hash',
  log: vi.fn(),
  debugLog: vi.fn(),
  DEBUG: false,
  MCP_REMOTE_VERSION: '1.0.0',
  // Must mirror the real implementation: the redirect URI registered with the authorization
  // server and the one checked against a cached registration have to match exactly.
  buildRedirectUrl: (host: string, port: number, callbackPath = '/oauth/callback') => `http://${host}:${port}${callbackPath}`,
}))
vi.mock('open', () => ({ default: vi.fn() }))
vi.mock('./device-authorization', async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  authorizeWithDeviceCode: vi.fn(),
}))
vi.mock('@modelcontextprotocol/client', async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  refreshAuthorization: vi.fn(),
}))

describe('NodeOAuthClientProvider - OAuth Scope Handling', () => {
  let provider: NodeOAuthClientProvider
  let mockReadJsonFile: any
  let mockWriteJsonFile: any
  let mockDeleteConfigFile: any

  const defaultOptions: OAuthProviderOptions = {
    serverUrl: 'https://example.com',
    callbackPort: 8080,
    host: 'localhost',
    serverUrlHash: 'test-hash',
  }

  beforeEach(() => {
    mockReadJsonFile = vi.mocked(mcpAuthConfig.readJsonFile)
    mockWriteJsonFile = vi.mocked(mcpAuthConfig.writeJsonFile)
    mockDeleteConfigFile = vi.mocked(mcpAuthConfig.deleteConfigFile)

    mockReadJsonFile.mockResolvedValue(undefined)
    mockWriteJsonFile.mockResolvedValue(undefined)
    mockDeleteConfigFile.mockResolvedValue(undefined)
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    vi.clearAllMocks()
  })

  describe('scope priority', () => {
    it('should prioritize custom scope from staticOAuthClientMetadata', () => {
      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        staticOAuthClientMetadata: {
          scope: 'custom read write',
        } as any,
      })

      const metadata = provider.clientMetadata
      expect(metadata.scope).toBe('custom read write')
    })

    it('should use scope from registration response', async () => {
      provider = new NodeOAuthClientProvider(defaultOptions)

      const clientInfo = {
        client_id: 'test-client',
        redirect_uris: ['http://localhost:8080/oauth/callback'],
        scope: 'openid email profile read:user',
      }

      await provider.saveClientInformation(clientInfo)
      await provider.clientInformation()

      const metadata = provider.clientMetadata
      expect(metadata.scope).toBe('openid email profile read:user')
    })

    it('should fallback to default scopes when none provided', () => {
      provider = new NodeOAuthClientProvider(defaultOptions)

      const metadata = provider.clientMetadata
      expect(metadata.scope).toBe('openid email profile')
    })
  })

  describe('authorization URL', () => {
    it('should include scope parameter in authorization URL', async () => {
      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        staticOAuthClientMetadata: {
          scope: 'github read:user',
        } as any,
      })

      const authUrl = new URL('https://auth.example.com/authorize')
      await provider.redirectToAuthorization(authUrl)

      expect(authUrl.searchParams.get('scope')).toBe('github read:user')
    })

    it('should include default scope in authorization URL when none specified', async () => {
      provider = new NodeOAuthClientProvider(defaultOptions)

      const authUrl = new URL('https://auth.example.com/authorize')
      await provider.redirectToAuthorization(authUrl)

      expect(authUrl.searchParams.get('scope')).toBe('openid email profile')
    })

    it.each(['invalid_client', 'unauthorized_client'])('reports a cached dynamic registration rejected with %s', async (errorCode) => {
      provider = new NodeOAuthClientProvider(defaultOptions)
      mockReadJsonFile.mockResolvedValueOnce({
        client_id: 'stale-client',
        redirect_uris: ['http://localhost:8080/oauth/callback'],
      })
      await provider.clientInformation()
      vi.stubGlobal(
        'fetch',
        vi.fn().mockResolvedValue({
          status: 400,
          json: async () => ({ error: errorCode }),
        }),
      )

      await expect(
        provider.redirectToAuthorization(new URL('https://auth.example.com/authorize?client_id=stale-client')),
      ).rejects.toMatchObject({ constructor: OAuthError, code: errorCode })

      expect(mockDeleteConfigFile).not.toHaveBeenCalled()
    })

    it('lets the SDK clear and re-register a cached dynamic client once', async () => {
      provider = new NodeOAuthClientProvider(defaultOptions)
      // The persisted discovery state is read first inside auth()
      mockReadJsonFile.mockResolvedValueOnce(undefined)
      mockReadJsonFile.mockResolvedValueOnce({
        client_id: 'stale-client',
        redirect_uris: ['http://localhost:8080/oauth/callback'],
      })
      const requests: string[] = []
      const fetchFn = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
        const url = input.toString()
        requests.push(`${init?.method ?? 'GET'} ${url}`)

        if (url === 'https://example.com/.well-known/oauth-protected-resource') {
          return new Response(null, { status: 404 })
        }
        if (url === 'https://example.com/.well-known/oauth-authorization-server') {
          return Response.json({
            issuer: 'https://example.com',
            authorization_endpoint: 'https://example.com/authorize',
            token_endpoint: 'https://example.com/token',
            registration_endpoint: 'https://example.com/register',
            response_types_supported: ['code'],
          })
        }
        if (url === 'https://example.com/register') {
          return Response.json(
            {
              client_id: 'fresh-client',
              redirect_uris: ['http://localhost:8080/oauth/callback'],
            },
            { status: 201 },
          )
        }
        if (url.startsWith('https://example.com/authorize?')) {
          return Response.json({ error: 'invalid_client' }, { status: 400 })
        }

        throw new Error(`Unexpected request: ${url}`)
      })
      vi.stubGlobal('fetch', fetchFn)

      await expect(
        auth(provider, {
          serverUrl: new URL(defaultOptions.serverUrl),
          fetchFn,
        }),
      ).resolves.toBe('REDIRECT')

      expect(mockDeleteConfigFile).toHaveBeenCalledWith('test-hash', 'client_info.json')
      // Nothing is stored to discard here, but the SDK still asks for its refused tokens to go
      expect(vi.mocked(mcpAuthConfig.deleteJsonFileIf)).toHaveBeenCalledWith(
        'test-hash',
        'tokens.json',
        expect.anything(),
        expect.any(Function),
      )
      expect(requests.filter((request) => request === 'POST https://example.com/register')).toHaveLength(1)
      expect(requests.filter((request) => request.startsWith('GET https://example.com/authorize?'))).toHaveLength(1)
    })

    it('opens the browser for the new registration after the stale one is cleared', async () => {
      const { default: open } = await import('open')
      const openedUrls: string[] = []
      vi.mocked(open).mockImplementation(async (url: string) => {
        openedUrls.push(url)
        return {} as any
      })
      vi.mocked(mcpAuthConfig.writeTextFile).mockResolvedValue(undefined)
      provider = new NodeOAuthClientProvider(defaultOptions)
      // The persisted discovery state is read first inside auth()
      mockReadJsonFile.mockResolvedValueOnce(undefined)
      mockReadJsonFile.mockResolvedValueOnce({
        client_id: 'stale-client',
        redirect_uris: ['http://localhost:8080/oauth/callback'],
      })
      const fetchFn = vi.fn(async (input: string | URL | Request) => {
        const url = input.toString()

        if (url === 'https://example.com/.well-known/oauth-protected-resource') {
          return new Response(null, { status: 404 })
        }
        if (url === 'https://example.com/.well-known/oauth-authorization-server') {
          return Response.json({
            issuer: 'https://example.com',
            authorization_endpoint: 'https://example.com/authorize',
            token_endpoint: 'https://example.com/token',
            registration_endpoint: 'https://example.com/register',
            response_types_supported: ['code'],
          })
        }
        if (url === 'https://example.com/register') {
          return Response.json(
            {
              client_id: 'fresh-client',
              redirect_uris: ['http://localhost:8080/oauth/callback'],
            },
            { status: 201 },
          )
        }
        if (url.startsWith('https://example.com/authorize?')) {
          return Response.json({ error: 'invalid_client' }, { status: 400 })
        }

        throw new Error(`Unexpected request: ${url}`)
      })
      vi.stubGlobal('fetch', fetchFn)

      await auth(provider, { serverUrl: new URL(defaultOptions.serverUrl), fetchFn })

      // The retry is a new sign-in for a new client. The stale client's flow must not suppress it,
      // and the verifier on disk must be the one the browser's challenge was made from.
      expect(openedUrls).toHaveLength(1)
      const opened = new URL(openedUrls[0])
      expect(opened.searchParams.get('client_id')).toBe('fresh-client')
      const savedVerifier = vi.mocked(mcpAuthConfig.writeTextFile).mock.calls.at(-1)?.[2]
      expect(opened.searchParams.get('code_challenge')).toBe(createHash('sha256').update(savedVerifier!).digest('base64url'))
    })

    it('reports a client the token endpoint refuses as refused, not as a changed authorization server', async () => {
      // A store that remembers, since the SDK's retry of the exchange reads back what the redirect leg saved
      const files = new Map<string, unknown>()
      mockReadJsonFile.mockImplementation(async (_hash: string, file: string) => files.get(file))
      mockWriteJsonFile.mockImplementation(async (_hash: string, file: string, data: unknown) => void files.set(file, data))
      mockDeleteConfigFile.mockImplementation(async (_hash: string, file: string) => void files.delete(file))
      const { default: open } = await import('open')
      const openedUrls: string[] = []
      vi.mocked(open).mockImplementation(async (url: string) => {
        openedUrls.push(url)
        return {} as any
      })
      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        staticOAuthClientInfo: {
          client_id: 'static-client',
          client_secret: 'wrong-secret',
          redirect_uris: ['http://localhost:8080/oauth/callback'],
        },
      })
      const fetchFn = vi.fn(async (input: string | URL | Request) => {
        const url = input.toString()

        if (url === 'https://example.com/.well-known/oauth-protected-resource') {
          return new Response(null, { status: 404 })
        }
        if (url === 'https://example.com/.well-known/oauth-authorization-server') {
          return Response.json({
            issuer: 'https://example.com',
            authorization_endpoint: 'https://example.com/authorize',
            token_endpoint: 'https://example.com/token',
            response_types_supported: ['code'],
          })
        }
        if (url === 'https://example.com/token') {
          return Response.json({ error: 'invalid_client' }, { status: 401 })
        }

        throw new Error(`Unexpected request: ${url}`)
      })
      vi.stubGlobal('fetch', fetchFn)
      const serverUrl = new URL(defaultOptions.serverUrl)

      await auth(provider, { serverUrl, fetchFn })
      provider.useAuthorizationState(new URL(openedUrls[0]).searchParams.get('state')!)

      // The SDK drops the client on this leg too, then retries the exchange with the same flow
      await expect(auth(provider, { serverUrl, authorizationCode: 'code', fetchFn })).rejects.toMatchObject({
        constructor: OAuthError,
        code: 'invalid_client',
      })
    })

    it('does not infer a stale registration from error_description text', async () => {
      provider = new NodeOAuthClientProvider(defaultOptions)
      mockReadJsonFile.mockResolvedValueOnce({
        client_id: 'cached-client',
        redirect_uris: ['http://localhost:8080/oauth/callback'],
      })
      await provider.clientInformation()
      vi.stubGlobal(
        'fetch',
        vi.fn().mockResolvedValue({
          status: 400,
          json: async () => ({
            error: 'invalid_request',
            error_description: "Client ID 'cached-client' is not registered with this server",
          }),
        }),
      )

      await provider.redirectToAuthorization(new URL('https://auth.example.com/authorize?client_id=cached-client'))

      expect(mockDeleteConfigFile).not.toHaveBeenCalled()
    })

    it('does not preflight a freshly registered dynamic client', async () => {
      provider = new NodeOAuthClientProvider(defaultOptions)
      await provider.saveClientInformation({
        client_id: 'fresh-client',
        redirect_uris: ['http://localhost:8080/oauth/callback'],
      })
      const preflight = vi.fn()
      vi.stubGlobal('fetch', preflight)

      await provider.redirectToAuthorization(new URL('https://auth.example.com/authorize?client_id=fresh-client'))

      expect(preflight).not.toHaveBeenCalled()
    })

    it('does not preflight a static client registration', async () => {
      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        staticOAuthClientInfo: {
          client_id: 'static-client',
          redirect_uris: ['http://localhost:8080/oauth/callback'],
        },
      })
      const preflight = vi.fn()
      vi.stubGlobal('fetch', preflight)

      await provider.clientInformation()
      await provider.redirectToAuthorization(new URL('https://auth.example.com/authorize?client_id=static-client'))

      expect(preflight).not.toHaveBeenCalled()
    })
  })

  describe('callback server before the browser', () => {
    const authUrl = () => new URL('https://auth.example.com/authorize')
    const browser = async () => (await import('open')).default

    it('binds the callback server before the browser is sent to the authorization URL', async () => {
      // Given a sign-in that has to be listening for its code before the browser follows the redirect
      const order: string[] = []
      const ensureCallbackServer = vi.fn(async () => {
        order.push('listen')
        return { skipBrowserAuth: false }
      })
      const open = await browser()
      vi.mocked(open).mockImplementation(async () => {
        order.push('browser')
        return {} as never
      })
      provider = new NodeOAuthClientProvider({ ...defaultOptions, ensureCallbackServer })

      // When the SDK opens the sign-in from inside its 401 handling
      await provider.redirectToAuthorization(authUrl())

      // Then the listener is already up by the time the browser gets the URL - the code would
      // otherwise be redirected at a port nothing is bound to and dropped
      expect(order).toEqual(['listen', 'browser'])
    })

    it('does not open a tab when another instance owns the sign-in', async () => {
      // Given a sibling instance already running the browser flow for this server
      const ensureCallbackServer = vi.fn(async () => ({ skipBrowserAuth: true }))
      const open = await browser()
      vi.mocked(open).mockClear()
      provider = new NodeOAuthClientProvider({ ...defaultOptions, ensureCallbackServer })

      // When this instance is asked to redirect as well
      await provider.redirectToAuthorization(authUrl())

      // Then there is no second tab: this instance cannot receive the code anyway
      expect(ensureCallbackServer).toHaveBeenCalledTimes(1)
      expect(open).not.toHaveBeenCalled()
    })

    it('still opens the browser when the callback server cannot start', async () => {
      // Given a listener that fails to bind, e.g. a pinned port held by an unrelated process
      const ensureCallbackServer = vi.fn(async () => {
        throw new Error('listen EADDRINUSE')
      })
      const open = await browser()
      vi.mocked(open).mockClear()
      vi.mocked(open).mockResolvedValue({} as never)
      provider = new NodeOAuthClientProvider({ ...defaultOptions, ensureCallbackServer })

      // When the redirect is attempted
      await expect(provider.redirectToAuthorization(authUrl())).resolves.toBeUndefined()

      // Then the sign-in is not made worse: the browser still opens, and the caller that handles
      // the 401 reports why the listener is missing
      expect(open).toHaveBeenCalledTimes(1)
    })
  })

  describe('scope from a live WWW-Authenticate challenge', () => {
    it('should keep the scopes a 403 insufficient_scope asked for', async () => {
      // Given a resource advertising only "read", and a call that turned out to need more
      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        protectedResourceMetadata: { resource: 'https://example.com', scopes_supported: ['read'] } as any,
      })

      // When the SDK re-runs authorization with the scopes the challenge named
      const authUrl = new URL('https://auth.example.com/authorize')
      authUrl.searchParams.set('scope', 'read write admin')
      await provider.redirectToAuthorization(authUrl)

      // Then they survive. Re-requesting "read" would just be refused again.
      expect(authUrl.searchParams.get('scope')).toBe('read write admin')
    })

    it('should still impose its own order on the scopes it supplied itself', async () => {
      // Given a client whose own priority puts the WWW-Authenticate scope above the resource's
      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        wwwAuthenticateScope: 'mcp:full',
        protectedResourceMetadata: { resource: 'https://example.com', scopes_supported: ['read'] } as any,
      })

      // When the SDK offers the resource metadata scopes, which it prefers and this client does not
      const authUrl = new URL('https://auth.example.com/authorize')
      authUrl.searchParams.set('scope', 'read')
      await provider.redirectToAuthorization(authUrl)

      // Then this client's choice still wins
      expect(authUrl.searchParams.get('scope')).toBe('mcp:full')
    })

    it('should let a user-pinned scope override the challenge', async () => {
      // Given a scope the user pinned because the advertised ones do not work for them
      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        staticOAuthClientMetadata: { scope: 'custom:only' } as any,
        protectedResourceMetadata: { resource: 'https://example.com', scopes_supported: ['read'] } as any,
      })

      const authUrl = new URL('https://auth.example.com/authorize')
      authUrl.searchParams.set('scope', 'read write admin')
      await provider.redirectToAuthorization(authUrl)

      // Then a challenge does not talk them out of it
      expect(authUrl.searchParams.get('scope')).toBe('custom:only')
    })
  })

  describe('backward compatibility', () => {
    it('should preserve existing custom scope behavior', () => {
      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        staticOAuthClientMetadata: {
          scope: 'user:email repo',
          client_name: 'My Custom Client',
        } as any,
      })

      const metadata = provider.clientMetadata

      expect(metadata).toMatchObject({
        scope: 'user:email repo',
        client_name: 'My Custom Client',
        redirect_uris: ['http://localhost:8080/oauth/callback'],
        token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        software_id: '2e6dc280-f3c3-4e01-99a7-8181dbd1d23d',
        software_version: '1.0.0',
      })
    })
  })

  describe('client id metadata document', () => {
    const CLIENT_METADATA_URL = 'https://client.example.com/.well-known/oauth-client-metadata'

    const providerFor = (client_id_metadata_document_supported?: boolean, clientMetadataUrl = CLIENT_METADATA_URL) =>
      new NodeOAuthClientProvider({
        ...defaultOptions,
        clientMetadataUrl,
        authorizationServerMetadata: {
          issuer: 'https://auth.example.com',
          ...(client_id_metadata_document_supported === undefined ? {} : { client_id_metadata_document_supported }),
        } as AuthorizationServerMetadata,
      })

    it('identifies the client by its metadata URL when the server accepts one', async () => {
      // Given a server advertising SEP-991 support
      provider = providerFor(true)

      // Then the URL is the client id, and nothing is registered
      await expect(provider.clientInformation()).resolves.toEqual({ client_id: CLIENT_METADATA_URL })
      expect(mockReadJsonFile).not.toHaveBeenCalledWith('test-hash', 'client_info.json', expect.anything())
    })

    it('prefers the metadata document to a registration cached before the flag was passed', async () => {
      // Given a dynamic registration already on disk
      mockReadJsonFile.mockResolvedValue({ client_id: 'registered-earlier', redirect_uris: ['http://localhost:8080/oauth/callback'] })
      provider = providerFor(true)

      // Then the flag takes effect immediately, rather than after the old registration expires
      await expect(provider.clientInformation()).resolves.toEqual({ client_id: CLIENT_METADATA_URL })
    })

    it('registers dynamically when the server does not advertise support', async () => {
      // Given a server that says nothing about client metadata documents
      mockReadJsonFile.mockResolvedValue(undefined)
      provider = providerFor(undefined)

      // Then we fall back rather than send a client id the server will not recognise
      await expect(provider.clientInformation()).resolves.toBeUndefined()
      expect(mockReadJsonFile).toHaveBeenCalledWith('test-hash', 'client_info.json', expect.anything())
    })

    it('registers dynamically when the server advertises support as false', async () => {
      mockReadJsonFile.mockResolvedValue(undefined)
      provider = providerFor(false)

      await expect(provider.clientInformation()).resolves.toBeUndefined()
    })

    it('lets static client information win over the metadata document', async () => {
      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        clientMetadataUrl: CLIENT_METADATA_URL,
        authorizationServerMetadata: {
          issuer: 'https://auth.example.com',
          client_id_metadata_document_supported: true,
        } as AuthorizationServerMetadata,
        staticOAuthClientInfo: { client_id: 'pinned-by-the-user' } as any,
      })

      await expect(provider.clientInformation()).resolves.toEqual({ client_id: 'pinned-by-the-user' })
    })

    it('does not cache the metadata URL as if it were a registration', async () => {
      // Given the SDK reaching its own SEP-991 branch and offering the derived id back
      provider = providerFor(true)

      await provider.saveClientInformation({ client_id: CLIENT_METADATA_URL } as any)

      // Then nothing is written: client_info.json holds full registrations, and this
      // one could never be read back out of it
      expect(mockWriteJsonFile).not.toHaveBeenCalled()
    })

    it('still caches a real registration when a metadata URL is set but unused', async () => {
      provider = providerFor(false)
      const registration = { client_id: 'issued-by-the-server', redirect_uris: ['http://localhost:8080/oauth/callback'] }

      await provider.saveClientInformation(registration as any)

      expect(mockWriteJsonFile).toHaveBeenCalledWith('test-hash', 'client_info.json', registration)
    })
  })

  describe('the device grant', () => {
    const deviceMetadata = {
      issuer: 'https://auth.example.com',
      token_endpoint: 'https://auth.example.com/token',
      device_authorization_endpoint: 'https://auth.example.com/device',
    } as AuthorizationServerMetadata

    const deviceProvider = (authorizationServerMetadata = deviceMetadata) =>
      new NodeOAuthClientProvider({ ...defaultOptions, useDeviceCode: true, authorizationServerMetadata })

    it('registers for the grant it intends to use', () => {
      // Given DCR, which would otherwise register a client the server will not let near this flow
      expect(deviceProvider().clientMetadata.grant_types).toEqual([DEVICE_CODE_GRANT_TYPE, 'refresh_token'])
    })

    it('leaves the authorization code grant alone by default', () => {
      provider = new NodeOAuthClientProvider(defaultOptions)

      expect(provider.clientMetadata.grant_types).toEqual(['authorization_code', 'refresh_token'])
    })

    it('signs in through the device flow instead of opening a browser', async () => {
      // Given a registered client and a server offering the grant
      mockReadJsonFile.mockResolvedValue({ client_id: 'c1', redirect_uris: ['http://localhost:8080/oauth/callback'] })
      vi.mocked(authorizeWithDeviceCode).mockResolvedValue({ access_token: 'at', token_type: 'Bearer', expires_in: 3600 } as any)

      // When the SDK asks for the user to be redirected
      await deviceProvider().redirectToAuthorization(new URL('https://auth.example.com/authorize?client_id=c1'))

      // Then no browser is opened, and the tokens the flow produced are on disk for the
      // reconnect above this to find - there is no callback for a code to arrive at
      const { default: open } = await import('open')
      expect(open).not.toHaveBeenCalled()
      expect(authorizeWithDeviceCode).toHaveBeenCalledWith(
        expect.objectContaining({
          clientInformation: expect.objectContaining({ client_id: 'c1' }),
          metadata: expect.objectContaining({ device_authorization_endpoint: 'https://auth.example.com/device' }),
          scope: 'openid email profile',
        }),
      )
      expect(mockWriteJsonFile).toHaveBeenCalledWith('test-hash', 'tokens.json', expect.objectContaining({ access_token: 'at' }))
    })

    it('sends the MCP server, not the authorization server, as the device grant resource', async () => {
      // Given an authorization server on a different origin than the MCP server
      mockReadJsonFile.mockResolvedValue({ client_id: 'c1', redirect_uris: ['http://localhost:8080/oauth/callback'] })
      vi.mocked(authorizeWithDeviceCode).mockResolvedValue({ access_token: 'at', token_type: 'Bearer', expires_in: 3600 } as any)
      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        useDeviceCode: true,
        authorizationServerMetadata: deviceMetadata,
        serverUrl: 'https://auth.example.com',
        resourceServerUrl: 'https://mcp.example.com/mcp',
        protectedResourceMetadata: { resource: 'https://mcp.example.com/mcp' } as any,
      })

      // selectResourceURL would otherwise compare the PRM resource against the authorization
      // server URL and throw, same as the proactive refresh path
      await provider.redirectToAuthorization(new URL('https://auth.example.com/authorize?client_id=c1'))

      expect(authorizeWithDeviceCode).toHaveBeenCalledWith(expect.objectContaining({ resource: new URL('https://mcp.example.com/mcp') }))
    })

    it('refuses rather than silently opening a browser the machine may not have', async () => {
      // Given a server that does not offer the grant at all
      mockReadJsonFile.mockResolvedValue({ client_id: 'c1', redirect_uris: [] })

      await expect(
        deviceProvider({ issuer: 'https://auth.example.com' } as AuthorizationServerMetadata).redirectToAuthorization(
          new URL('https://auth.example.com/authorize'),
        ),
      ).rejects.toThrow('does not offer the device grant')

      expect(authorizeWithDeviceCode).not.toHaveBeenCalled()
    })
  })

  describe('token endpoint authentication method', () => {
    const methodFor = (token_endpoint_auth_methods_supported?: string[]) =>
      new NodeOAuthClientProvider({
        ...defaultOptions,
        authorizationServerMetadata: {
          issuer: 'https://auth.example.com',
          ...(token_endpoint_auth_methods_supported ? { token_endpoint_auth_methods_supported } : {}),
        } as AuthorizationServerMetadata,
      }).clientMetadata.token_endpoint_auth_method

    it('registers as a public client when there is no metadata to read', () => {
      // Given a server we discovered nothing about
      provider = new NodeOAuthClientProvider(defaultOptions)

      // Then PKCE alone, which is what every server working today already gets
      expect(provider.clientMetadata.token_endpoint_auth_method).toBe('none')
    })

    it('registers as a public client when the metadata omits the list', () => {
      expect(methodFor(undefined)).toBe('none')
    })

    it('registers as a public client when the server accepts one', () => {
      // Given a server that takes public clients, we stay one rather than
      // accept a secret we have nowhere safe to keep
      expect(methodFor(['client_secret_basic', 'none'])).toBe('none')
    })

    it('takes a client secret when the server will not accept public clients', () => {
      // Given the metadata from issue #184, which offers no public-client method
      // Then registration asks for one the server will actually honour
      expect(methodFor(['client_secret_post', 'private_key_jwt'])).toBe('client_secret_post')
    })

    it('falls back to basic auth when the server does not offer post', () => {
      expect(methodFor(['client_secret_basic'])).toBe('client_secret_basic')
    })

    it('prefers post to basic when the server offers both', () => {
      expect(methodFor(['client_secret_basic', 'client_secret_post'])).toBe('client_secret_post')
    })

    it('stays a public client when it can perform none of the methods offered', () => {
      // Given a server wanting a signed assertion, which this client has no key to produce.
      // Registering as something we cannot carry out would only move the failure to the
      // token request, so we register the one way we can and let the server object.
      expect(methodFor(['private_key_jwt', 'tls_client_auth'])).toBe('none')
    })

    it('lets a user-pinned method override what the server advertises', () => {
      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        authorizationServerMetadata: {
          issuer: 'https://auth.example.com',
          token_endpoint_auth_methods_supported: ['client_secret_post'],
        } as AuthorizationServerMetadata,
        staticOAuthClientMetadata: { token_endpoint_auth_method: 'client_secret_basic' } as any,
      })

      expect(provider.clientMetadata.token_endpoint_auth_method).toBe('client_secret_basic')
    })
  })

  describe('a changed scope request', () => {
    /**
     * The token read for the old request is what goes - and only that one, not a token a sibling
     * saved in its place after it was read.
     */
    const expectDiscarded = () => {
      const call = vi.mocked(mcpAuthConfig.deleteJsonFileIf).mock.calls.find(([, file]) => file === 'tokens.json')
      expect(call).toBeDefined()
      const shouldDelete = call![3] as (stored: unknown) => boolean
      expect(shouldDelete({ access_token: 'at', token_type: 'Bearer' })).toBe(true)
      expect(shouldDelete({ access_token: 'saved-by-a-sibling', token_type: 'Bearer' })).toBe(false)
    }
    const expectNothingDiscarded = () => {
      expect(mockDeleteConfigFile).not.toHaveBeenCalled()
      expect(vi.mocked(mcpAuthConfig.deleteJsonFileIf)).not.toHaveBeenCalled()
    }

    const storedWith = (requested_scope: string | undefined) => {
      mockReadJsonFile.mockResolvedValue({
        access_token: 'at',
        refresh_token: 'rt',
        token_type: 'Bearer',
        expires_in: 3600,
        ...(requested_scope === undefined ? {} : { requested_scope }),
      })
    }

    it('signs in again when a scope is added to the configuration', async () => {
      // Given a token obtained when only read access was configured
      provider = new NodeOAuthClientProvider({ ...defaultOptions, staticOAuthClientMetadata: { scope: 'a.read a.write' } as any })
      storedWith('a.read')

      // Then it is discarded, so the next flow asks for both
      await expect(provider.tokens()).resolves.toBeUndefined()
      expectDiscarded()
    })

    it('keeps a token the server granted less scope than we asked for', async () => {
      // Given a server that granted a subset, which RFC 6749 3.3 permits
      provider = new NodeOAuthClientProvider({ ...defaultOptions, staticOAuthClientMetadata: { scope: 'a.read a.write' } as any })
      mockReadJsonFile.mockResolvedValue({
        access_token: 'at',
        refresh_token: 'rt',
        token_type: 'Bearer',
        expires_in: 3600,
        scope: 'a.read',
        requested_scope: 'a.read a.write',
      })

      // Then nothing is discarded. Signing in again would return the same narrower grant, so
      // treating it as a reason to retry is a loop with nothing to end it.
      await expect(provider.tokens()).resolves.toMatchObject({ access_token: 'at' })
      expectNothingDiscarded()
    })

    it('keeps the sign-in when nothing describes the scope to ask for', async () => {
      provider = new NodeOAuthClientProvider(defaultOptions)
      storedWith('openid profile offline_access')

      await expect(provider.tokens()).resolves.toMatchObject({ access_token: 'at' })
      expectNothingDiscarded()
    })

    it('signs in again when a server advertises the same scopes the fallback happens to name', async () => {
      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        protectedResourceMetadata: { resource: 'https://example.com', scopes_supported: ['openid', 'email', 'profile'] } as any,
      })
      storedWith('openid profile offline_access')

      await expect(provider.tokens()).resolves.toBeUndefined()
      expectDiscarded()
    })

    it('reuses a token when the configuration has not changed', async () => {
      provider = new NodeOAuthClientProvider({ ...defaultOptions, staticOAuthClientMetadata: { scope: 'a.read' } as any })
      storedWith('a.read')

      await expect(provider.tokens()).resolves.toMatchObject({ access_token: 'at' })
      expectNothingDiscarded()
    })

    it('keeps a token when the cached registration is what narrowed the scope (#389)', async () => {
      // Given a server whose authorization metadata advertises more scopes than the client
      // registered for, and a token obtained for the registered scope
      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        authorizationServerMetadata: {
          issuer: 'https://auth.example.com',
          scopes_supported: ['reader', 'writer', 'observability', 'offline_access'],
        } as AuthorizationServerMetadata,
      })
      mockReadJsonFile.mockImplementation(async (_hash: string, name: string) => {
        if (name === 'client_info.json') {
          return {
            client_id: 'test-client',
            redirect_uris: ['http://localhost:8080/oauth/callback'],
            scope: 'reader writer observability',
          }
        }
        if (name === 'tokens.json') {
          return {
            access_token: 'at',
            refresh_token: 'rt',
            token_type: 'Bearer',
            expires_in: 3600,
            requested_scope: 'reader writer observability',
          }
        }
        return undefined
      })

      // Then the first tokens() call of a fresh process keeps it. Comparing against the
      // authorization server's wider list instead of the stored registration would delete it.
      await expect(provider.tokens()).resolves.toMatchObject({ access_token: 'at' })
      expectNothingDiscarded()
    })

    it('leaves a token stored before this was recorded alone', async () => {
      // Nobody should be signed out by upgrading
      provider = new NodeOAuthClientProvider({ ...defaultOptions, staticOAuthClientMetadata: { scope: 'a.read' } as any })
      storedWith(undefined)

      await expect(provider.tokens()).resolves.toMatchObject({ access_token: 'at' })
      expectNothingDiscarded()
    })
  })

  describe('token exchange loop protection', () => {
    const anAccessToken = { access_token: 'at', token_type: 'Bearer', expires_in: 3600 } as any

    /** Saves repeatedly until the brake bites, returning how many got through. */
    const saveUntilRefused = async (limit = 60) => {
      for (let attempt = 1; attempt <= limit; attempt++) {
        try {
          await provider.saveTokens({ ...anAccessToken })
        } catch {
          return attempt
        }
      }
      return undefined
    }

    it('allows the few refreshes a burst of concurrent requests can legitimately cause', async () => {
      provider = new NodeOAuthClientProvider(defaultOptions)

      for (let i = 0; i < 10; i++) {
        await expect(provider.saveTokens({ ...anAccessToken })).resolves.toBeUndefined()
      }
    })

    it('stops once tokens are issued faster than any token lifetime could explain', async () => {
      provider = new NodeOAuthClientProvider(defaultOptions)

      // A server rejecting every token it is handed makes this unbounded without the brake
      const refusedAt = await saveUntilRefused()

      expect(refusedAt).toBeDefined()
      expect(refusedAt).toBeLessThanOrEqual(25)
    })

    it('does not send the user to a browser while it is refusing to exchange', async () => {
      provider = new NodeOAuthClientProvider(defaultOptions)
      await saveUntilRefused()

      // Otherwise a refused refresh just becomes a full sign-in, and the storm reappears as tabs
      await expect(provider.redirectToAuthorization(new URL('https://auth.example.com/authorize'))).rejects.toThrow(/token exchanges/)
    })

    it('exchanges again once the burst has aged out', async () => {
      vi.useFakeTimers()
      try {
        vi.setSystemTime(new Date('2026-01-01T00:00:00Z'))
        provider = new NodeOAuthClientProvider(defaultOptions)
        await saveUntilRefused()

        // The window slides, so a client that stopped hammering is not punished forever
        vi.setSystemTime(new Date('2026-01-01T00:01:00Z'))

        await expect(provider.saveTokens({ ...anAccessToken })).resolves.toBeUndefined()
      } finally {
        vi.useRealTimers()
      }
    })
  })

  describe('credential invalidation', () => {
    it('should reset to default scopes after client invalidation', async () => {
      provider = new NodeOAuthClientProvider(defaultOptions)

      const clientInfo = {
        client_id: 'test-client',
        redirect_uris: ['http://localhost:8080/oauth/callback'],
        scope: 'extracted custom scopes',
      }

      mockReadJsonFile.mockResolvedValueOnce(clientInfo)
      await provider.clientInformation()
      expect(provider.clientMetadata.scope).toBe('extracted custom scopes')

      await provider.invalidateCredentials('client')

      expect(provider.clientMetadata.scope).toBe('openid email profile')
      expect(mockDeleteConfigFile).toHaveBeenCalledWith('test-hash', 'client_info.json')
    })

    it('should not delete client info when invalidating only tokens', async () => {
      provider = new NodeOAuthClientProvider(defaultOptions)

      await provider.invalidateCredentials('tokens')

      expect(vi.mocked(mcpAuthConfig.deleteJsonFileIf)).toHaveBeenCalledWith(
        'test-hash',
        'tokens.json',
        expect.anything(),
        expect.any(Function),
      )
      expect(mockDeleteConfigFile).not.toHaveBeenCalledWith('test-hash', 'client_info.json')
    })
  })

  /**
   * The store is shared, so by the time an instance is asked to discard "the refused token", the
   * file may hold the fresh one a sibling saved after redeeming the same refresh token first
   * (issues #389, #380). Only a token this instance has seen refused is the one meant.
   */
  describe('Feature: Discarding only the token that was refused', () => {
    const stored = (overrides: Record<string, unknown> = {}) => ({
      access_token: 'at-1',
      refresh_token: 'rt-1',
      token_type: 'Bearer',
      ...overrides,
    })
    const json = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
    const refreshGrant = (refreshToken: string): RequestInit => ({
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: refreshToken }),
    })

    /** Asks the predicate the provider handed the store whether it would delete this content. */
    const discards = async (content: unknown) => {
      await provider.invalidateCredentials('tokens')
      const call = vi.mocked(mcpAuthConfig.deleteJsonFileIf).mock.calls.at(-1)!
      return (call[3] as (stored: unknown) => boolean)(content)
    }

    beforeEach(() => {
      provider = new NodeOAuthClientProvider(defaultOptions)
      vi.mocked(mcpAuthConfig.acquireConfigLease).mockResolvedValue('lease-1')
    })

    it('Scenario: A token whose refresh token the authorization server refused is discarded', async () => {
      mockReadJsonFile.mockResolvedValue(stored())
      const fetchFn = provider.coordinateTokenRequests(async () => json(400, { error: 'invalid_grant' }))

      await fetchFn('https://auth.example.com/token', refreshGrant('rt-1'))

      expect(await discards(stored())).toBe(true)
      // A sibling's replacement carries another refresh token, and is not what was refused
      expect(await discards(stored({ access_token: 'at-2', refresh_token: 'rt-2' }))).toBe(false)
    })

    it('Scenario: A token the MCP server answered with 401 is discarded', async () => {
      const fetchFn = provider.coordinateTokenRequests(async () => new Response('Unauthorized', { status: 401 }))

      await fetchFn('https://example.com/mcp', { method: 'POST', headers: { Authorization: 'Bearer at-1' }, body: '{}' })

      expect(await discards(stored())).toBe(true)
      expect(await discards(stored({ access_token: 'at-2', refresh_token: 'rt-2' }))).toBe(false)
    })

    it('Scenario: A token never seen refused is kept', async () => {
      expect(await discards(stored())).toBe(false)
    })

    it('Scenario: A token file that cannot be read is discarded', async () => {
      expect(await discards(undefined)).toBe(true)
    })

    it('Scenario: A server error says nothing about the refresh token', async () => {
      mockReadJsonFile.mockResolvedValue(stored())
      const fetchFn = provider.coordinateTokenRequests(async () => json(503, { error: 'temporarily_unavailable' }))

      await fetchFn('https://auth.example.com/token', refreshGrant('rt-1'))

      expect(await discards(stored())).toBe(false)
    })

    it('Scenario: A token whose refresh was refused with invalid_request or unknown_error is discarded while a sibling token survives', async () => {
      mockReadJsonFile.mockResolvedValue(stored())
      const fetchFn = provider.coordinateTokenRequests(async () => json(400, { error: 'unknown_error', error_description: 'retry' }))

      await fetchFn('https://auth.example.com/token', refreshGrant('rt-1'))

      expect(await discards(stored())).toBe(true)
      expect(await discards(stored({ access_token: 'at-2', refresh_token: 'rt-2' }))).toBe(false)
    })

    it('Scenario: Rate-limiting a refresh says nothing about the refresh token', async () => {
      mockReadJsonFile.mockResolvedValue(stored())
      const fetchFn = provider.coordinateTokenRequests(async () => json(429, { error: 'too_many_requests' }))

      await fetchFn('https://auth.example.com/token', refreshGrant('rt-1'))

      expect(await discards(stored())).toBe(false)
    })
  })

  // Regression tests for https://github.com/geelen/mcp-remote/issues/235:
  // concurrent mcp-remote processes for the same server used to share a single
  // code_verifier.txt file, so a second process starting mid-flow would silently
  // overwrite the first process's verifier and break its PKCE token exchange.
  describe('PKCE code verifier isolation across flows', () => {
    let mockReadTextFile: any
    let mockWriteTextFile: any

    beforeEach(() => {
      mockReadTextFile = vi.mocked(mcpAuthConfig.readTextFile)
      mockWriteTextFile = vi.mocked(mcpAuthConfig.writeTextFile)
      mockWriteTextFile.mockResolvedValue(undefined)
      mockReadTextFile.mockResolvedValue('test-verifier')
    })

    it('should save the code verifier to a filename scoped to the authorization state', async () => {
      provider = new NodeOAuthClientProvider(defaultOptions)

      // The SDK asks for the state first, and that is what opens the flow the verifier belongs to
      const state = provider.state()
      await provider.saveCodeVerifier('test-verifier')

      expect(mockWriteTextFile).toHaveBeenCalledWith('test-hash', `code_verifier_${state}.txt`, 'test-verifier')
      // Two processes for the same server must never target the same filename
      expect(mockWriteTextFile).not.toHaveBeenCalledWith('test-hash', 'code_verifier.txt', 'test-verifier')
    })

    it('should read the code verifier back from the same flow-scoped filename', async () => {
      provider = new NodeOAuthClientProvider(defaultOptions)

      const state = provider.state()
      await provider.codeVerifier()

      expect(mockReadTextFile).toHaveBeenCalledWith('test-hash', `code_verifier_${state}.txt`, expect.any(String))
    })

    it('should not leave its verifier behind once the flow has produced tokens', async () => {
      provider = new NodeOAuthClientProvider(defaultOptions)

      const state = provider.state()
      await provider.saveTokens({ access_token: 'token', token_type: 'Bearer' } as any)

      expect(mockDeleteConfigFile).toHaveBeenCalledWith('test-hash', `code_verifier_${state}.txt`)
      expect(vi.mocked(mcpAuthConfig.deleteStaleConfigFiles)).toHaveBeenCalledWith('test-hash', 'code_verifier_', expect.any(Number))
    })

    it('should read the verifier of the flow a code came from, not its own', async () => {
      provider = new NodeOAuthClientProvider(defaultOptions)
      // A tab opened by an instance the host has since stopped
      provider.useAuthorizationState('11111111-2222-3333-4444-555555555555')

      await provider.codeVerifier()

      expect(mockReadTextFile).toHaveBeenCalledWith(
        'test-hash',
        'code_verifier_11111111-2222-3333-4444-555555555555.txt',
        expect.any(String),
      )
    })

    it('should ignore a state it could not have issued', async () => {
      provider = new NodeOAuthClientProvider(defaultOptions)

      const state = provider.state()
      // A crafted state would otherwise be interpolated straight into a config file path
      provider.useAuthorizationState('../../../../etc/passwd')
      await provider.codeVerifier()

      expect(mockReadTextFile).toHaveBeenCalledWith('test-hash', `code_verifier_${state}.txt`, expect.any(String))
    })

    it('should delete the flow-scoped verifier file when invalidating the verifier scope', async () => {
      provider = new NodeOAuthClientProvider(defaultOptions)

      const state = provider.state()
      await provider.invalidateCredentials('verifier')

      expect(mockDeleteConfigFile).toHaveBeenCalledWith('test-hash', `code_verifier_${state}.txt`)
    })

    it('should delete the flow-scoped verifier file when invalidating all credentials', async () => {
      provider = new NodeOAuthClientProvider(defaultOptions)

      const state = provider.state()
      await provider.invalidateCredentials('all')

      expect(mockDeleteConfigFile).toHaveBeenCalledWith('test-hash', `code_verifier_${state}.txt`)
    })
  })

  /**
   * A server that serves `initialize` unauthenticated but 401s the GET stream and `tools/call` -
   * spec-legal pre-auth discovery - puts three transport arms into `auth()` at once. Each used to
   * overwrite the previous one's verifier under a state fixed for the whole process, so the
   * exchange presented one flow's verifier against another's challenge and failed `invalid_grant`
   * every time, unrecoverably. See https://github.com/punkpeye/mcp-remote/issues/353.
   */
  describe('Feature: Concurrent demands for authorization', () => {
    /** What the SDK puts in the authorization URL for a given verifier. */
    const challengeFor = (verifier: string) => createHash('sha256').update(verifier).digest('base64url')

    const authorizeUrl = (verifier: string) => {
      const url = new URL('https://auth.example.com/authorize')
      url.searchParams.set('code_challenge', challengeFor(verifier))
      url.searchParams.set('code_challenge_method', 'S256')
      return url
    }

    /** The verifier that actually reached disk, as the exchange would later read it back. */
    const savedVerifier = () => {
      const write = vi.mocked(mcpAuthConfig.writeTextFile).mock.calls.at(-1)
      return write?.[2]
    }

    let openedUrls: string[]

    beforeEach(async () => {
      vi.mocked(mcpAuthConfig.writeTextFile).mockResolvedValue(undefined)
      const { default: open } = await import('open')
      vi.mocked(open).mockResolvedValue({} as any)
      openedUrls = []
      vi.mocked(open).mockImplementation(async (url: string) => {
        openedUrls.push(url)
        return {} as any
      })
      provider = new NodeOAuthClientProvider(defaultOptions)
    })

    it('sends the browser to the challenge whose verifier is the one on disk', async () => {
      // Given two arms entering auth() at once, each with its own PKCE pair
      const first = provider.state()
      const second = provider.state()

      // Then they are one sign-in, so the code that comes back names one verifier
      expect(second).toBe(first)

      await provider.saveCodeVerifier('verifier-from-first-arm')
      await provider.saveCodeVerifier('verifier-from-second-arm')

      // The first to land is kept: overwriting it is what broke the exchange
      expect(savedVerifier()).toBe('verifier-from-first-arm')
      expect(vi.mocked(mcpAuthConfig.writeTextFile)).toHaveBeenCalledTimes(1)

      await provider.redirectToAuthorization(authorizeUrl('verifier-from-first-arm'))
      await provider.redirectToAuthorization(authorizeUrl('verifier-from-second-arm'))

      // One browser tab, and it carries the challenge the saved verifier redeems
      expect(openedUrls).toHaveLength(1)
      expect(new URL(openedUrls[0]).searchParams.get('code_challenge')).toBe(challengeFor(savedVerifier()!))
    })

    it('does not depend on which arm reaches the verifier first', async () => {
      // Given the arms interleave the other way round - both take a state before either saves
      provider.state()
      provider.state()

      await provider.saveCodeVerifier('verifier-from-second-arm')
      await provider.saveCodeVerifier('verifier-from-first-arm')

      // Then whichever arm saved first still owns the flow, and nothing overwrote it
      expect(savedVerifier()).toBe('verifier-from-second-arm')
      expect(vi.mocked(mcpAuthConfig.writeTextFile)).toHaveBeenCalledTimes(1)

      // And the browser follows the verifier that was kept, not the arm that took a state first
      await provider.redirectToAuthorization(authorizeUrl('verifier-from-first-arm'))
      await provider.redirectToAuthorization(authorizeUrl('verifier-from-second-arm'))

      expect(openedUrls).toHaveLength(1)
      expect(new URL(openedUrls[0]).searchParams.get('code_challenge')).toBe(challengeFor(savedVerifier()!))
    })

    it('gives the next sign-in its own flow once this one has produced tokens', async () => {
      // Given a flow that completed
      const first = provider.state()
      await provider.saveCodeVerifier('first-flow-verifier')
      await provider.redirectToAuthorization(authorizeUrl('first-flow-verifier'))
      await provider.saveTokens({ access_token: 'token', token_type: 'Bearer' } as any)

      // When the server asks for a sign-in again
      const second = provider.state()
      await provider.saveCodeVerifier('second-flow-verifier')
      await provider.redirectToAuthorization(authorizeUrl('second-flow-verifier'))

      // Then it is a flow of its own, with its own state, verifier and browser tab - a finished
      // sign-in must never suppress the next one
      expect(second).not.toBe(first)
      expect(savedVerifier()).toBe('second-flow-verifier')
      expect(openedUrls).toHaveLength(2)
      expect(new URL(openedUrls[1]).searchParams.get('code_challenge')).toBe(challengeFor('second-flow-verifier'))
    })

    it('redeems a concurrent flow with the verifier the browser was sent to', async () => {
      // Given the arms raced and the callback came back naming their shared state
      const state = provider.state()
      provider.state()
      await provider.saveCodeVerifier('verifier-from-first-arm')
      await provider.saveCodeVerifier('verifier-from-second-arm')

      provider.useAuthorizationState(state)
      await provider.codeVerifier()

      // Then the exchange reads the verifier that matches the challenge in the browser URL
      expect(vi.mocked(mcpAuthConfig.readTextFile)).toHaveBeenCalledWith('test-hash', `code_verifier_${state}.txt`, expect.any(String))
    })
  })

  describe('scopes_supported parsing', () => {
    it('should use custom scopes without filtering', () => {
      const metadata: AuthorizationServerMetadata = {
        issuer: 'https://example.com',
        scopes_supported: ['openid', 'email', 'profile'],
      }

      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        staticOAuthClientMetadata: {
          scope: 'openid email profile custom:read custom:write',
        } as any,
        authorizationServerMetadata: metadata,
      })

      const clientMetadata = provider.clientMetadata
      // Should use all requested scopes without filtering
      expect(clientMetadata.scope).toBe('openid email profile custom:read custom:write')
    })

    it('should use requested scopes regardless of scopes_supported', () => {
      const metadata: AuthorizationServerMetadata = {
        issuer: 'https://example.com',
        scopes_supported: ['some', 'other', 'scopes'],
      }

      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        staticOAuthClientMetadata: {
          scope: 'custom:read custom:write',
        } as any,
        authorizationServerMetadata: metadata,
      })

      const clientMetadata = provider.clientMetadata
      // Should use requested scopes even if not in scopes_supported
      expect(clientMetadata.scope).toBe('custom:read custom:write')
    })

    it('should use scopes when scopes_supported is missing', () => {
      const metadata: AuthorizationServerMetadata = {
        issuer: 'https://example.com',
        // No scopes_supported
      }

      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        staticOAuthClientMetadata: {
          scope: 'custom:read custom:write special:scope',
        } as any,
        authorizationServerMetadata: metadata,
      })

      const clientMetadata = provider.clientMetadata
      expect(clientMetadata.scope).toBe('custom:read custom:write special:scope')
    })

    it('should use scopes when scopes_supported is empty', () => {
      const metadata: AuthorizationServerMetadata = {
        issuer: 'https://example.com',
        scopes_supported: [],
      }

      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        staticOAuthClientMetadata: {
          scope: 'custom:read custom:write',
        } as any,
        authorizationServerMetadata: metadata,
      })

      const clientMetadata = provider.clientMetadata
      expect(clientMetadata.scope).toBe('custom:read custom:write')
    })

    it('should use scopes when no metadata is provided', () => {
      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        staticOAuthClientMetadata: {
          scope: 'custom:read custom:write',
        } as any,
      })

      const clientMetadata = provider.clientMetadata
      expect(clientMetadata.scope).toBe('custom:read custom:write')
    })

    it('should use scopes from client registration response', async () => {
      const metadata: AuthorizationServerMetadata = {
        issuer: 'https://example.com',
        scopes_supported: ['openid', 'email'],
      }

      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        authorizationServerMetadata: metadata,
      })

      const clientInfo = {
        client_id: 'test-client',
        redirect_uris: ['http://localhost:8080/oauth/callback'],
        scope: 'openid email profile custom:read',
      }

      await provider.saveClientInformation(clientInfo)
      await provider.clientInformation()

      const clientMetadata = provider.clientMetadata
      // Should use all scopes from registration response
      expect(clientMetadata.scope).toBe('openid email profile custom:read')
    })

    it('should use scopes_supported when no user or client scopes provided', () => {
      const metadata: AuthorizationServerMetadata = {
        issuer: 'https://example.com',
        scopes_supported: ['openid', 'email'],
      }

      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        authorizationServerMetadata: metadata,
      })

      const clientMetadata = provider.clientMetadata
      // Should use scopes_supported when nothing else is provided
      expect(clientMetadata.scope).toBe('openid email')
    })

    it('should omit scope when authorization server advertises scopes_supported: []', () => {
      const metadata: AuthorizationServerMetadata = {
        issuer: 'https://example.com',
        scopes_supported: [],
      }

      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        authorizationServerMetadata: metadata,
      })

      expect(provider.clientMetadata.scope).toBeUndefined()
    })

    it('should omit scope when protected resource advertises scopes_supported: []', () => {
      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        protectedResourceMetadata: {
          resource: 'https://example.com',
          scopes_supported: [],
        } as any,
      })

      expect(provider.clientMetadata.scope).toBeUndefined()
    })

    it('should still fall back to defaults when protected resource omits scopes_supported', () => {
      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        protectedResourceMetadata: {
          resource: 'https://example.com',
        } as any,
      })

      expect(provider.clientMetadata.scope).toBe('openid email profile')
    })

    it('should omit scope query param when scopes_supported is []', async () => {
      const metadata: AuthorizationServerMetadata = {
        issuer: 'https://example.com',
        scopes_supported: [],
      }

      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        authorizationServerMetadata: metadata,
      })

      const authUrl = new URL('https://auth.example.com/authorize')
      await provider.redirectToAuthorization(authUrl)

      expect(authUrl.searchParams.has('scope')).toBe(false)
    })

    it('should treat empty scope string as no scope and use default', () => {
      provider = new NodeOAuthClientProvider({
        ...defaultOptions,
        staticOAuthClientMetadata: {
          scope: '',
        } as any,
      })

      const clientMetadata = provider.clientMetadata
      // Empty scope should fallback to default
      expect(clientMetadata.scope).toBe('openid email profile')
    })
  })
})

// The SDK feeds a single `resource` value into the authorization, token and refresh
// requests via selectResourceURL(). These tests pin that value, because RFC 8707 §2.2
// requires the token request to carry the same resource that was authorized.
describe('NodeOAuthClientProvider - RFC 8707 resource indicator', () => {
  const defaultOptions: OAuthProviderOptions = {
    serverUrl: 'https://mcp.example.com/mcp',
    callbackPort: 8080,
    host: 'localhost',
    serverUrlHash: 'test-hash',
  }
  const prm: any = { resource: 'https://mcp.example.com' }
  const defaultResource = new URL('https://mcp.example.com/mcp')

  it('defers to the SDK default when no resource options are given', () => {
    const provider = new NodeOAuthClientProvider(defaultOptions)
    // Left undefined so selectResourceURL applies its Protected Resource Metadata logic
    expect(provider.validateResourceURL).toBeUndefined()
  })

  it('sends the user-supplied --resource to token requests too, not just authorize', async () => {
    const provider = new NodeOAuthClientProvider({ ...defaultOptions, authorizeResource: 'https://tenant1.example.com/' })
    const resolved = await provider.validateResourceURL!(defaultResource, prm.resource)
    // Previously this resolved to the PRM resource, so the authorize request said tenant1
    // while the token request said mcp.example.com and the server could reject the exchange.
    expect(String(resolved)).toBe('https://tenant1.example.com/')
  })

  it('omits the resource entirely when disabled', async () => {
    const provider = new NodeOAuthClientProvider({ ...defaultOptions, skipResourceParameter: true })
    expect(await provider.validateResourceURL!(defaultResource, prm.resource)).toBeUndefined()
  })

  it('lets the disable flag win over an explicit resource', async () => {
    const provider = new NodeOAuthClientProvider({
      ...defaultOptions,
      authorizeResource: 'https://tenant1.example.com/',
      skipResourceParameter: true,
    })
    expect(await provider.validateResourceURL!(defaultResource, prm.resource)).toBeUndefined()
  })

  it('no longer rewrites the resource on the authorization URL after the fact', async () => {
    const provider = new NodeOAuthClientProvider({ ...defaultOptions, authorizeResource: 'https://tenant1.example.com/' })
    const authUrl = new URL('https://auth.example.com/authorize')
    await provider.redirectToAuthorization(authUrl)
    // The SDK sets `resource` from validateResourceURL before we ever see the URL, so the
    // provider must not touch it - that post-hoc rewrite was the source of the mismatch.
    expect(authUrl.searchParams.has('resource')).toBe(false)
  })
})

/**
 * After a 401 the SDK redeems the refresh token itself, through the transport's fetch. Unleased,
 * instances that meet the 401 together each spend the same refresh token (issues #389, #380).
 */
describe("NodeOAuthClientProvider - the SDK's refresh, held to the refresh lease", () => {
  const options: OAuthProviderOptions = {
    serverUrl: 'https://example.com/mcp',
    callbackPort: 8080,
    host: 'localhost',
    serverUrlHash: 'test-hash',
  }
  const tokenEndpoint = 'https://auth.example.com/token'
  const tokens = (overrides: Record<string, unknown> = {}) => ({
    access_token: 'at-1',
    refresh_token: 'rt-1',
    token_type: 'Bearer',
    expires_in: 3600,
    expires_at: Date.now() + 3_600_000,
    ...overrides,
  })
  const json = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
  const refreshGrant = (refreshToken: string): RequestInit => ({
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: refreshToken }),
  })
  const refusedWith401 = { method: 'POST', headers: { Authorization: 'Bearer at-1', 'Content-Type': 'application/json' }, body: '{}' }

  /** Successive reads of tokens.json; the last one keeps being read. */
  let store: unknown[]
  let tokenEndpointFetch: any
  let provider: NodeOAuthClientProvider

  beforeEach(() => {
    store = [tokens()]
    vi.mocked(mcpAuthConfig.readJsonFile)
      .mockReset()
      .mockImplementation(async (_hash: string, file: string) =>
        file !== 'tokens.json' ? undefined : store.length > 1 ? store.shift() : store[0],
      )
    vi.mocked(mcpAuthConfig.writeJsonFile).mockReset().mockResolvedValue(undefined)
    vi.mocked(mcpAuthConfig.acquireConfigLease).mockReset().mockResolvedValue('lease-1')
    vi.mocked(mcpAuthConfig.readConfigLease).mockReset().mockResolvedValue(undefined)
    vi.mocked(mcpAuthConfig.releaseConfigLease).mockReset().mockResolvedValue(undefined)
    tokenEndpointFetch = vi.fn(async () =>
      json(200, { access_token: 'at-2', refresh_token: 'rt-2', token_type: 'Bearer', expires_in: 3600 }),
    )
    provider = new NodeOAuthClientProvider(options)
  })

  afterEach(() => {
    vi.mocked(mcpAuthConfig.acquireConfigLease).mockReset()
    vi.mocked(mcpAuthConfig.readConfigLease).mockReset()
    vi.clearAllMocks()
  })

  it('Scenario: The refresh goes out under the lease, and its result is saved before the lease is let go', async () => {
    const response = await provider.coordinateTokenRequests(tokenEndpointFetch)(tokenEndpoint, refreshGrant('rt-1'))

    expect(tokenEndpointFetch).toHaveBeenCalledTimes(1)
    await expect(response.json()).resolves.toMatchObject({ access_token: 'at-2' })
    // Saved by the time the next instance in line gets the lease, so it does not redeem rt-1 again
    const write = vi.mocked(mcpAuthConfig.writeJsonFile)
    expect(write).toHaveBeenCalledWith('test-hash', 'tokens.json', expect.objectContaining({ access_token: 'at-2', refresh_token: 'rt-2' }))
    expect(write.mock.invocationCallOrder[0]).toBeLessThan(vi.mocked(mcpAuthConfig.releaseConfigLease).mock.invocationCallOrder[0])
  })

  it('Scenario: An instance that waited answers with the token its sibling saved, without redeeming again', async () => {
    store = [tokens(), tokens({ access_token: 'at-2', refresh_token: 'rt-2' })]
    vi.mocked(mcpAuthConfig.acquireConfigLease).mockResolvedValue(undefined)
    vi.mocked(mcpAuthConfig.readConfigLease).mockResolvedValue({ pid: 4242, nonce: 'theirs', at: Date.now(), live: true })

    const response = await provider.coordinateTokenRequests(tokenEndpointFetch)(tokenEndpoint, refreshGrant('rt-1'))

    expect(tokenEndpointFetch).not.toHaveBeenCalled()
    const answer = await response.json()
    expect(answer).toMatchObject({ access_token: 'at-2', refresh_token: 'rt-2' })
    // The store keeps the expiry absolute; a token response carries what is left of it
    expect(answer.expires_in).toBeGreaterThan(3500)
  })

  it('Scenario: A 401 on an older token is answered with the newer one already on disk', async () => {
    // Given a request refused with at-1, and a sibling that has saved at-2 since
    store = [tokens({ access_token: 'at-2', refresh_token: 'rt-2' })]
    const fetchFn = provider.coordinateTokenRequests(async (url, init) =>
      String(url) === tokenEndpoint ? tokenEndpointFetch(url, init) : new Response('Unauthorized', { status: 401 }),
    )
    await fetchFn('https://example.com/mcp', refusedWith401)

    // When the SDK refreshes what tokens() hands it now
    const response = await fetchFn(tokenEndpoint, refreshGrant('rt-2'))

    // Then at-2 is tried before anything rotates it away
    expect(tokenEndpointFetch).not.toHaveBeenCalled()
    await expect(response.json()).resolves.toMatchObject({ access_token: 'at-2' })
  })

  it('Scenario: A token the MCP server refused is redeemed, not handed back', async () => {
    const fetchFn = provider.coordinateTokenRequests(async (url, init) =>
      String(url) === tokenEndpoint ? tokenEndpointFetch(url, init) : new Response('Unauthorized', { status: 401 }),
    )
    await fetchFn('https://example.com/mcp', refusedWith401)

    const response = await fetchFn(tokenEndpoint, refreshGrant('rt-1'))

    expect(tokenEndpointFetch).toHaveBeenCalledTimes(1)
    await expect(response.json()).resolves.toMatchObject({ access_token: 'at-2' })
  })

  it('Scenario: The refresh token redeemed is the one on disk, not one already replaced', async () => {
    // A sibling rotated, but its token has already expired too - no answer, and rt-1 is spent
    store = [tokens(), tokens({ access_token: 'at-x', refresh_token: 'rt-rotated', expires_at: Date.now() - 1000 })]

    await provider.coordinateTokenRequests(tokenEndpointFetch)(tokenEndpoint, refreshGrant('rt-1'))

    const [, sent] = tokenEndpointFetch.mock.calls[0]
    expect(new URLSearchParams(sent.body).get('refresh_token')).toBe('rt-rotated')
  })

  it('Scenario: An MCP message goes through untouched, whatever its text says', async () => {
    const inner = vi.fn(async () => json(200, {}))
    const init = {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { arguments: { q: 'grant_type=refresh_token&refresh_token=rt-1' } },
      }),
    }

    await provider.coordinateTokenRequests(inner as any)('https://example.com/mcp', init)

    expect(inner).toHaveBeenCalledWith('https://example.com/mcp', init)
    expect(vi.mocked(mcpAuthConfig.acquireConfigLease)).not.toHaveBeenCalled()
  })
})

describe('NodeOAuthClientProvider - proactive token refresh', () => {
  const options: OAuthProviderOptions = {
    serverUrl: 'https://example.com/mcp',
    callbackPort: 8080,
    host: 'localhost',
    serverUrlHash: 'test-hash',
  }

  const storedTokens = (overrides: Record<string, unknown> = {}) => ({
    access_token: 'stale-token',
    refresh_token: 'r1',
    token_type: 'Bearer',
    expires_in: 3600,
    ...overrides,
  })

  let mockReadJsonFile: any
  let mockWriteJsonFile: any
  let mockRefresh: any

  beforeEach(() => {
    mockReadJsonFile = vi.mocked(mcpAuthConfig.readJsonFile)
    mockWriteJsonFile = vi.mocked(mcpAuthConfig.writeJsonFile)
    mockRefresh = vi.mocked(refreshAuthorization)
    mockWriteJsonFile.mockResolvedValue(undefined)
    vi.mocked(mcpAuthConfig.deleteConfigFile).mockResolvedValue(undefined)
    vi.mocked(mcpAuthConfig.acquireConfigLease).mockResolvedValue('lease-1')
    vi.mocked(mcpAuthConfig.releaseConfigLease).mockResolvedValue(undefined)

    // Any client_info read hands back a registered client; tokens.json is per-test
    mockReadJsonFile.mockImplementation(async (_hash: string, file: string) =>
      file === 'client_info.json' ? { client_id: 'c1', client_secret: 's1', redirect_uris: [] } : undefined,
    )
  })

  afterEach(() => {
    vi.clearAllMocks()
  })

  const withStoredTokens = (tokens: Record<string, unknown>) =>
    mockReadJsonFile.mockImplementation(async (_hash: string, file: string) =>
      file === 'client_info.json' ? { client_id: 'c1', client_secret: 's1', redirect_uris: [] } : tokens,
    )

  it('Scenario: an absolute expiry is persisted alongside the token', async () => {
    const provider = new NodeOAuthClientProvider(options)
    const before = Date.now()

    await provider.saveTokens({ access_token: 'a', refresh_token: 'r', token_type: 'Bearer', expires_in: 3600 } as any)

    const [, file, written] = mockWriteJsonFile.mock.calls[0]
    expect(file).toBe('tokens.json')
    // expires_in alone is meaningless once on disk; the absolute time is what a
    // later process can actually compare against
    expect(written.expires_at).toBeGreaterThanOrEqual(before + 3600 * 1000)
  })

  it('Scenario: a token that is still valid is returned untouched', async () => {
    withStoredTokens(storedTokens({ expires_at: Date.now() + 10 * 60 * 1000 }))
    const provider = new NodeOAuthClientProvider(options)

    const result = await provider.tokens()

    expect(result?.access_token).toBe('stale-token')
    expect(mockRefresh).not.toHaveBeenCalled()
  })

  it('Scenario: an expired token is refreshed before it is ever sent', async () => {
    withStoredTokens(storedTokens({ expires_at: Date.now() - 1000 }))
    mockRefresh.mockResolvedValue({ access_token: 'fresh-token', refresh_token: 'r2', token_type: 'Bearer', expires_in: 3600 })
    const provider = new NodeOAuthClientProvider(options)

    const result = await provider.tokens()

    // Renewed up front, rather than after the server rejects the stale token -
    // a server that answers expiry with 400 or 403 never reaches the SDK's 401 path
    expect(mockRefresh).toHaveBeenCalledTimes(1)
    expect(mockRefresh.mock.calls[0][1].refreshToken).toBe('r1')
    expect(result?.access_token).toBe('fresh-token')
  })

  it('Scenario: proactive refresh works when the authorization server is on a different origin than the MCP server', async () => {
    withStoredTokens(storedTokens({ expires_at: Date.now() - 1000 }))
    mockRefresh.mockResolvedValue({ access_token: 'fresh-token', refresh_token: 'r2', token_type: 'Bearer', expires_in: 3600 })
    const provider = new NodeOAuthClientProvider({
      ...options,
      serverUrl: 'https://auth.example.com/',
      resourceServerUrl: 'https://mcp.example.com/mcp',
      protectedResourceMetadata: { resource: 'https://mcp.example.com/mcp' } as any,
    })

    const result = await provider.tokens()

    // selectResourceURL compares the PRM resource against options.serverUrl, which is the
    // authorization server here - without resourceServerUrl that mismatches and throws, so
    // this used to fall back to the stale token on every refresh
    expect(mockRefresh).toHaveBeenCalledTimes(1)
    expect(mockRefresh.mock.calls[0][1].resource?.toString()).toBe('https://mcp.example.com/mcp')
    expect(result?.access_token).toBe('fresh-token')
  })

  const heldLease = (overrides: Record<string, unknown> = {}) => ({ pid: 4242, nonce: 'theirs', at: Date.now(), live: true, ...overrides })

  it('Scenario: an instance waits for the sibling already refreshing rather than spending the token twice', async () => {
    const expired = storedTokens({ expires_at: Date.now() - 1000 })
    const renewed = storedTokens({ access_token: 'from-sibling', refresh_token: 'r2', expires_at: Date.now() + 3_600_000 })
    mockReadJsonFile.mockResolvedValueOnce(expired).mockResolvedValue(renewed)
    vi.mocked(mcpAuthConfig.acquireConfigLease).mockResolvedValue(undefined)
    vi.mocked(mcpAuthConfig.readConfigLease).mockResolvedValue(heldLease())
    const provider = new NodeOAuthClientProvider(options)

    await expect(provider.tokens()).resolves.toMatchObject({ access_token: 'from-sibling' })
    // The whole point: one refresh_token use per host, not one per instance
    expect(mockRefresh).not.toHaveBeenCalled()
  })

  it('Scenario: a lease its owner died holding is taken over rather than waited out', async () => {
    withStoredTokens(storedTokens({ expires_at: Date.now() - 1000 }))
    mockRefresh.mockResolvedValue({ access_token: 'fresh-token', refresh_token: 'r2', token_type: 'Bearer', expires_in: 3600 })
    vi.mocked(mcpAuthConfig.acquireConfigLease).mockResolvedValueOnce(undefined).mockResolvedValue('lease-2')
    // An instance killed mid-refresh leaves its lease behind; nothing will ever release it
    vi.mocked(mcpAuthConfig.readConfigLease).mockResolvedValue(heldLease({ live: false }))
    const provider = new NodeOAuthClientProvider(options)

    await expect(provider.tokens()).resolves.toMatchObject({ access_token: 'fresh-token' })
    expect(mockRefresh).toHaveBeenCalledTimes(1)
  })

  it('Scenario: a sibling that finished without a token is not followed by a second attempt', async () => {
    withStoredTokens(storedTokens({ expires_at: Date.now() - 1000 }))
    vi.mocked(mcpAuthConfig.acquireConfigLease).mockResolvedValue(undefined)
    // The lease is released whether the refresh worked or not, so its absence says the sibling
    // has had its turn - and retrying a token it may already have spent is the storm being avoided
    vi.mocked(mcpAuthConfig.readConfigLease).mockResolvedValue(undefined)
    const provider = new NodeOAuthClientProvider(options)

    await expect(provider.tokens()).resolves.toMatchObject({ access_token: 'stale-token' })
    expect(mockRefresh).not.toHaveBeenCalled()
    expect(vi.mocked(mcpAuthConfig.acquireConfigLease)).toHaveBeenCalledTimes(1)
  })

  it('Scenario: the token redeemed is the one on disk once the lease is held', async () => {
    // A sibling rotated between this instance reading the token and winning the lease. Redeeming
    // what was read would spend a token the server has already retired.
    mockReadJsonFile
      .mockResolvedValueOnce(storedTokens({ expires_at: Date.now() - 1000 }))
      .mockResolvedValue(storedTokens({ refresh_token: 'r-rotated', expires_at: Date.now() - 1000 }))
    mockRefresh.mockResolvedValue({ access_token: 'fresh-token', refresh_token: 'r3', token_type: 'Bearer', expires_in: 3600 })
    const provider = new NodeOAuthClientProvider(options)

    await provider.tokens()

    expect(mockRefresh.mock.calls[0][1].refreshToken).toBe('r-rotated')
  })

  it('Scenario: a lease that cannot be taken at all does not fail the request', async () => {
    withStoredTokens(storedTokens({ expires_at: Date.now() - 1000 }))
    mockRefresh.mockResolvedValue({ access_token: 'fresh-token', refresh_token: 'r2', token_type: 'Bearer', expires_in: 3600 })
    vi.mocked(mcpAuthConfig.acquireConfigLease).mockRejectedValue(new Error('EACCES'))
    const provider = new NodeOAuthClientProvider(options)

    // tokens() runs on every outgoing request; an unwritable store is for the refresh to report
    await expect(provider.tokens()).resolves.toMatchObject({ access_token: 'fresh-token' })
    expect(vi.mocked(mcpAuthConfig.releaseConfigLease)).not.toHaveBeenCalled()
  })

  it('Scenario: concurrent requests share a single refresh', async () => {
    withStoredTokens(storedTokens({ expires_at: Date.now() - 1000 }))
    mockRefresh.mockImplementation(
      async () =>
        new Promise((resolve) =>
          setTimeout(() => resolve({ access_token: 'fresh-token', refresh_token: 'r2', token_type: 'Bearer', expires_in: 3600 }), 10),
        ),
    )
    const provider = new NodeOAuthClientProvider(options)

    const results = await Promise.all([provider.tokens(), provider.tokens(), provider.tokens()])

    // tokens() runs on every outgoing request. With refresh token rotation a
    // second parallel use of the same token can invalidate the whole chain.
    expect(mockRefresh).toHaveBeenCalledTimes(1)
    expect(results.map((r) => r?.access_token)).toEqual(['fresh-token', 'fresh-token', 'fresh-token'])
  })

  it('Scenario: a process about to exit leaves the refresh token alone', async () => {
    withStoredTokens(storedTokens({ expires_at: Date.now() - 1000 }))
    const provider = new NodeOAuthClientProvider(options)

    // When the process ends its session on the way out, and that DELETE asks for the token
    provider.prepareToExit()
    const result = await provider.tokens()

    // Then it gets the one at hand: a refresh the exit cuts off would leave a spent token on disk
    expect(result?.access_token).toBe('stale-token')
    expect(mockRefresh).not.toHaveBeenCalled()
  })

  it('Scenario: a refresh already under way when the process is about to exit is waited for', async () => {
    withStoredTokens(storedTokens({ expires_at: Date.now() - 1000 }))
    let answer!: (tokens: unknown) => void
    mockRefresh.mockReturnValue(new Promise((resolve) => (answer = resolve)))
    const provider = new NodeOAuthClientProvider(options)
    const request = provider.tokens()
    await vi.waitFor(() => expect(mockRefresh).toHaveBeenCalledTimes(1))

    provider.prepareToExit()
    const onTheWayOut = provider.tokens()
    answer({ access_token: 'fresh-token', refresh_token: 'r2', token_type: 'Bearer', expires_in: 3600 })

    // The refresh token is spent by now, so what it was spent on has to reach the disk
    await expect(Promise.all([request, onTheWayOut])).resolves.toMatchObject([
      { access_token: 'fresh-token' },
      { access_token: 'fresh-token' },
    ])
    expect(mockRefresh).toHaveBeenCalledTimes(1)
  })

  it('Scenario: a failed refresh falls back to the stored token', async () => {
    withStoredTokens(storedTokens({ expires_at: Date.now() - 1000 }))
    mockRefresh.mockRejectedValue(new Error('authorization server unreachable'))
    const provider = new NodeOAuthClientProvider(options)

    const result = await provider.tokens()

    // The SDK's own 401 handling is still there to catch this; never hand back
    // a blank access token, which some servers reject as a malformed request
    expect(result?.access_token).toBe('stale-token')
  })

  it('Scenario: an expired token with no refresh token is left alone', async () => {
    withStoredTokens({ access_token: 'stale-token', token_type: 'Bearer', expires_in: 3600, expires_at: Date.now() - 1000 })
    const provider = new NodeOAuthClientProvider(options)

    const result = await provider.tokens()

    expect(mockRefresh).not.toHaveBeenCalled()
    expect(result?.access_token).toBe('stale-token')
  })

  describe('the ID token as the bearer credential', () => {
    /** An unsigned JWT: nothing here verifies one, it only reads `exp` to decide when to renew. */
    const idToken = (expiresAt: number, label = 'id') =>
      [
        Buffer.from(JSON.stringify({ alg: 'none' })).toString('base64url'),
        Buffer.from(JSON.stringify({ sub: label, exp: Math.floor(expiresAt / 1000) })).toString('base64url'),
        '',
      ].join('.')

    it('Scenario: the access token is still what gets sent by default', async () => {
      // Given a server that issued both, and no flag asking for the ID token
      const token = idToken(Date.now() + 10 * 60 * 1000)
      withStoredTokens(storedTokens({ id_token: token, expires_at: Date.now() + 10 * 60 * 1000 }))

      const result = await new NodeOAuthClientProvider(options).tokens()

      expect(result?.access_token).toBe('stale-token')
    })

    it('Scenario: the ID token is presented when the server verifies identity', async () => {
      // Given a server reading claims off an ID token rather than checking scopes (issue #219)
      const token = idToken(Date.now() + 10 * 60 * 1000)
      withStoredTokens(storedTokens({ id_token: token, expires_at: Date.now() + 10 * 60 * 1000 }))

      const result = await new NodeOAuthClientProvider({ ...options, useIdToken: true }).tokens()

      // Then it is the credential on the wire, while the refresh token is untouched
      expect(result?.access_token).toBe(token)
      expect(result?.refresh_token).toBe('r1')
    })

    it('Scenario: renewal follows the ID token, not the access token beside it', async () => {
      // Given an ID token about to expire and an access token good for another ten minutes
      withStoredTokens(storedTokens({ id_token: idToken(Date.now() + 10_000, 'old'), expires_at: Date.now() + 10 * 60 * 1000 }))
      const fresh = idToken(Date.now() + 60 * 60 * 1000, 'new')
      mockRefresh.mockResolvedValue({
        access_token: 'fresh-token',
        id_token: fresh,
        refresh_token: 'r2',
        token_type: 'Bearer',
        expires_in: 3600,
      })

      const result = await new NodeOAuthClientProvider({ ...options, useIdToken: true }).tokens()

      // Then the credential is renewed before it is sent, which reading expires_in alone would miss
      expect(mockRefresh).toHaveBeenCalledTimes(1)
      expect(result?.access_token).toBe(fresh)
    })

    it('Scenario: an expired access token beside a good ID token is not worth a refresh', async () => {
      // Given the reverse: the access token has lapsed but the ID token has an hour left
      const token = idToken(Date.now() + 60 * 60 * 1000)
      withStoredTokens(storedTokens({ id_token: token, expires_at: Date.now() - 1000 }))

      const result = await new NodeOAuthClientProvider({ ...options, useIdToken: true }).tokens()

      // Then nothing is renewed: the lapsed token is not the one being sent, and spending a
      // refresh token on it risks the rotation chain for a credential nobody will see
      expect(mockRefresh).not.toHaveBeenCalled()
      expect(result?.access_token).toBe(token)
    })

    it('Scenario: an ID token whose expiry cannot be read falls back to the access token expiry', async () => {
      withStoredTokens(storedTokens({ id_token: 'not-a-jwt', expires_at: Date.now() + 10 * 60 * 1000 }))

      const result = await new NodeOAuthClientProvider({ ...options, useIdToken: true }).tokens()

      // Not refreshed on the strength of an expiry we could not read
      expect(mockRefresh).not.toHaveBeenCalled()
      expect(result?.access_token).toBe('not-a-jwt')
    })

    it('Scenario: a server that issues no ID token is reported once, not on every request', async () => {
      withStoredTokens(storedTokens({ expires_at: Date.now() + 10 * 60 * 1000 }))
      const provider = new NodeOAuthClientProvider({ ...options, useIdToken: true })
      const warnings = () => vi.mocked(log).mock.calls.filter(([message]) => String(message).includes('--use-id-token'))

      const first = await provider.tokens()
      await provider.tokens()
      await provider.tokens()

      // One clean rejection from the server beats a sign-in loop that returns the same tokens,
      // and tokens() runs on every outgoing request, so the warning cannot repeat
      expect(first?.access_token).toBe('stale-token')
      expect(warnings()).toHaveLength(1)
    })
  })
})

describe('NodeOAuthClientProvider - Extra authorization parameters', () => {
  const defaultOptions: OAuthProviderOptions = {
    serverUrl: 'https://example.com',
    callbackPort: 8080,
    host: 'localhost',
    serverUrlHash: 'test-hash',
  }

  beforeEach(() => {
    vi.mocked(mcpAuthConfig.readJsonFile).mockResolvedValue(undefined)
    vi.mocked(mcpAuthConfig.writeJsonFile).mockResolvedValue(undefined)
    vi.mocked(mcpAuthConfig.deleteConfigFile).mockResolvedValue(undefined)
    vi.mocked(mcpAuthConfig.acquireConfigLease).mockResolvedValue('lease-1')
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    vi.clearAllMocks()
  })

  it('should put the requested parameters on the authorization URL', async () => {
    // Given the parameters Google needs to part with a refresh token
    const provider = new NodeOAuthClientProvider({
      ...defaultOptions,
      authorizeParams: { access_type: 'offline', prompt: 'consent' },
    })

    // When the user is sent to authorize
    const authUrl = new URL('https://accounts.google.com/o/oauth2/v2/auth')
    await provider.redirectToAuthorization(authUrl)

    // Then the server sees them
    expect(authUrl.searchParams.get('access_type')).toBe('offline')
    expect(authUrl.searchParams.get('prompt')).toBe('consent')
  })

  it('should let a requested parameter override one this client chose', async () => {
    // Given a scope this client would otherwise decide for itself
    const provider = new NodeOAuthClientProvider({
      ...defaultOptions,
      staticOAuthClientMetadata: { scope: 'openid email' } as any,
      authorizeParams: { scope: 'openid' },
    })

    const authUrl = new URL('https://auth.example.com/authorize')
    await provider.redirectToAuthorization(authUrl)

    // Then the explicit request wins, because that is what the escape hatch is for
    expect(authUrl.searchParams.get('scope')).toBe('openid')
  })

  it('should add nothing of its own when none are supplied', async () => {
    // Given a provider configured exactly as before the flag existed
    const provider = new NodeOAuthClientProvider({ ...defaultOptions })

    const authUrl = new URL('https://auth.example.com/authorize?response_type=code')
    await provider.redirectToAuthorization(authUrl)

    // Then the URL carries only what this client already decided for itself - `scope` is
    // applyScope's doing, not the new flag's
    expect([...authUrl.searchParams.keys()].sort()).toEqual(['response_type', 'scope'])
  })
})

describe('NodeOAuthClientProvider - scope on refresh_token grants (Entra AADSTS90009)', () => {
  const options: OAuthProviderOptions = {
    serverUrl: 'https://example.com/mcp',
    callbackPort: 8080,
    host: 'localhost',
    serverUrlHash: 'test-hash',
  }

  let mockReadJsonFile: any
  let mockRefresh: any

  const withClient = (client: Record<string, unknown>, tokens?: Record<string, unknown>) =>
    mockReadJsonFile.mockImplementation(async (_hash: string, file: string) => (file === 'client_info.json' ? client : tokens))

  const tokenRequest = (grantType: string, extra: Record<string, string> = {}) => new URLSearchParams({ grant_type: grantType, ...extra })

  beforeEach(() => {
    mockReadJsonFile = vi.mocked(mcpAuthConfig.readJsonFile)
    mockRefresh = vi.mocked(refreshAuthorization)
    vi.mocked(mcpAuthConfig.writeJsonFile).mockResolvedValue(undefined)
    vi.mocked(mcpAuthConfig.deleteConfigFile).mockResolvedValue(undefined)
    vi.mocked(mcpAuthConfig.acquireConfigLease).mockResolvedValue('lease-1')
    vi.mocked(mcpAuthConfig.releaseConfigLease).mockResolvedValue(undefined)
    withClient({ client_id: 'c1', redirect_uris: [] })
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    vi.clearAllMocks()
  })

  it('Scenario: a refresh_token grant carries client_id and the scope this client authorized with', async () => {
    const provider = new NodeOAuthClientProvider({ ...options, staticOAuthClientMetadata: { scope: 'openid api://app/read' } as any })
    const headers = new Headers()
    const params = tokenRequest('refresh_token', { refresh_token: 'r1' })

    await provider.addClientAuthentication(headers, params, 'https://as.example.com/token', {
      token_endpoint_auth_methods_supported: ['none'],
    } as any)

    // The SDK skips its own client authentication once a hook exists, so the hook must supply it
    expect(params.get('client_id')).toBe('c1')
    // The parameter the SDK omits, and the one Entra needs when the client id is also the resource id
    expect(params.get('scope')).toBe('openid api://app/read')
  })

  it('Scenario: an authorization_code exchange is left without a scope', async () => {
    const provider = new NodeOAuthClientProvider({ ...options, staticOAuthClientMetadata: { scope: 'openid api://app/read' } as any })
    const params = tokenRequest('authorization_code', { code: 'abc' })

    await provider.addClientAuthentication(new Headers(), params, 'https://as.example.com/token', undefined)

    expect(params.get('client_id')).toBe('c1')
    expect(params.has('scope')).toBe(false)
  })

  it('Scenario: a scope the caller already set is kept', async () => {
    const provider = new NodeOAuthClientProvider({ ...options, staticOAuthClientMetadata: { scope: 'openid api://app/read' } as any })
    const params = tokenRequest('refresh_token', { refresh_token: 'r1', scope: 'api://app/read' })

    await provider.addClientAuthentication(new Headers(), params, 'https://as.example.com/token', undefined)

    expect(params.get('scope')).toBe('api://app/read')
  })

  it('Scenario: the scope the server granted is repeated, not the wider one that was asked for', async () => {
    withClient({ client_id: 'c1', redirect_uris: [] }, { access_token: 'a1', token_type: 'Bearer', scope: 'api://app/read' })
    const provider = new NodeOAuthClientProvider({
      ...options,
      staticOAuthClientMetadata: { scope: 'openid api://app/read api://app/write' } as any,
    })
    const params = tokenRequest('refresh_token', { refresh_token: 'r1' })

    await provider.addClientAuthentication(new Headers(), params, 'https://as.example.com/token', undefined)

    // RFC 6749 section 6: a refresh may not name a scope the resource owner never granted
    expect(params.get('scope')).toBe('api://app/read')
  })

  it('Scenario: a .default the server added to the grant is not repeated (Entra AADSTS70011)', async () => {
    // Entra echoes the resource-specific scopes plus `.default`, then rejects that mix on refresh
    withClient(
      { client_id: 'c1', redirect_uris: [] },
      {
        access_token: 'a1',
        token_type: 'Bearer',
        scope: 'api://app/read api://app/write api://app/.default',
        requested_scope: 'openid offline_access api://app/read api://app/write',
      },
    )
    const provider = new NodeOAuthClientProvider(options)
    const params = tokenRequest('refresh_token', { refresh_token: 'r1' })

    await provider.addClientAuthentication(new Headers(), params, 'https://as.example.com/token', undefined)

    expect(params.get('scope')).toBe('api://app/read api://app/write')
  })

  it('Scenario: the stored request is used when the current configuration would ask for something else', async () => {
    withClient(
      { client_id: 'c1', redirect_uris: [] },
      { access_token: 'a1', token_type: 'Bearer', scope: 'api://app/read api://app/.default', requested_scope: 'api://app/read' },
    )
    const provider = new NodeOAuthClientProvider(options)
    const params = tokenRequest('refresh_token', { refresh_token: 'r1' })

    await provider.addClientAuthentication(new Headers(), params, 'https://as.example.com/token', undefined)

    expect(params.get('scope')).toBe('api://app/read')
  })

  it('Scenario: a grant that shares no scope with the request is repeated as granted', async () => {
    // e.g. asked for `.default`, and the server answered with the scopes it expands to
    withClient(
      { client_id: 'c1', redirect_uris: [] },
      { access_token: 'a1', token_type: 'Bearer', scope: 'api://app/read api://app/write', requested_scope: 'api://app/.default' },
    )
    const provider = new NodeOAuthClientProvider(options)
    const params = tokenRequest('refresh_token', { refresh_token: 'r1' })

    await provider.addClientAuthentication(new Headers(), params, 'https://as.example.com/token', undefined)

    expect(params.get('scope')).toBe('api://app/read api://app/write')
  })

  it('Scenario: a grant with no .default in it is repeated as granted, even where it renames what was asked for', async () => {
    // Google answers `email` with `https://www.googleapis.com/auth/userinfo.email`. Narrowed to the
    // entries that still match, the refresh would ask for `openid` alone and get a token without email.
    withClient(
      { client_id: 'c1', redirect_uris: [] },
      {
        access_token: 'a1',
        token_type: 'Bearer',
        scope: 'openid https://www.googleapis.com/auth/userinfo.email',
        requested_scope: 'openid email',
      },
    )
    const provider = new NodeOAuthClientProvider(options)
    const params = tokenRequest('refresh_token', { refresh_token: 'r1' })

    await provider.addClientAuthentication(new Headers(), params, 'https://as.example.com/token', undefined)

    expect(params.get('scope')).toBe('openid https://www.googleapis.com/auth/userinfo.email')
  })

  it('Scenario: a server that advertises no scopes gets a refresh with no scope parameter at all', async () => {
    const provider = new NodeOAuthClientProvider({
      ...options,
      protectedResourceMetadata: { resource: 'https://example.com', scopes_supported: [] } as any,
    })
    const params = tokenRequest('refresh_token', { refresh_token: 'r1' })

    await provider.addClientAuthentication(new Headers(), params, 'https://as.example.com/token', undefined)

    // `scope=` is malformed, not empty, and this is the same server the authorization omitted it for
    expect(params.has('scope')).toBe(false)
  })

  it('Scenario: a confidential client keeps client_secret_basic on the header, not in the body', async () => {
    withClient({ client_id: 'c1', client_secret: 's1', redirect_uris: [] })
    const provider = new NodeOAuthClientProvider(options)
    const headers = new Headers()
    const params = tokenRequest('refresh_token', { refresh_token: 'r1' })

    await provider.addClientAuthentication(headers, params, 'https://as.example.com/token', {
      token_endpoint_auth_methods_supported: ['client_secret_basic'],
    } as any)

    expect(headers.get('Authorization')).toBe(`Basic ${Buffer.from('c1:s1').toString('base64')}`)
    expect(params.has('client_id')).toBe(false)
    expect(params.has('client_secret')).toBe(false)
  })

  it('Scenario: the proactive refresh hands the SDK this hook', async () => {
    withClient(
      { client_id: 'c1', redirect_uris: [] },
      { access_token: 'stale', refresh_token: 'r1', token_type: 'Bearer', expires_in: 3600, expires_at: Date.now() - 1000 },
    )
    mockRefresh.mockResolvedValue({ access_token: 'fresh', refresh_token: 'r2', token_type: 'Bearer', expires_in: 3600 })
    const provider = new NodeOAuthClientProvider(options)

    await provider.tokens()

    expect(mockRefresh).toHaveBeenCalledTimes(1)
    expect(mockRefresh.mock.calls[0][1].addClientAuthentication).toBe(provider.addClientAuthentication)
  })

  describe('a server that refuses the scope on a refresh', () => {
    const tokenEndpoint = 'https://as.example.com/token'
    const json = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
    const issued = { access_token: 'at-2', refresh_token: 'rt-2', token_type: 'Bearer', expires_in: 3600 }

    /** Builds the refresh request the way the SDK does: the hook runs over the bare grant. */
    const sdkRefresh = async (provider: NodeOAuthClientProvider): Promise<RequestInit> => {
      const headers = new Headers({ 'Content-Type': 'application/x-www-form-urlencoded' })
      const params = tokenRequest('refresh_token', { refresh_token: 'rt-1' })
      await provider.addClientAuthentication(headers, params, tokenEndpoint, undefined)
      return { method: 'POST', headers, body: params }
    }

    const bodyOf = (call: unknown[]) => (call[1] as RequestInit).body as URLSearchParams

    // Salesforce answers any refresh that carries `scope` with invalid_request, before it looks at the token
    const salesforce = () =>
      vi.fn(async (_url: unknown, init?: RequestInit) =>
        (init!.body as URLSearchParams).has('scope')
          ? json(400, { error: 'invalid_request', error_description: 'scope parameter not supported' })
          : json(200, issued),
      )

    // Entra answers a refresh that carries no scope with AADSTS90009, which is also a 400 invalid_request
    const entra = () =>
      vi.fn(async (_url: unknown, init?: RequestInit) =>
        (init!.body as URLSearchParams).has('scope')
          ? json(200, issued)
          : json(400, { error: 'invalid_request', error_description: 'AADSTS90009: requesting a token for itself' }),
      )

    it('Scenario: the SDK refresh is sent again without scope, and succeeds (issue #396)', async () => {
      const provider = new NodeOAuthClientProvider({
        ...options,
        staticOAuthClientMetadata: { scope: 'mcp_api refresh_token offline_access' } as any,
      })
      const endpoint = salesforce()

      const response = await provider.coordinateTokenRequests(endpoint as any)(tokenEndpoint, await sdkRefresh(provider))

      expect(response.status).toBe(200)
      await expect(response.json()).resolves.toMatchObject({ access_token: 'at-2' })
      expect(endpoint).toHaveBeenCalledTimes(2)
      expect(bodyOf(endpoint.mock.calls[0]).get('scope')).toBe('mcp_api refresh_token offline_access')
      // Everything but the scope is what the first attempt sent
      expect(bodyOf(endpoint.mock.calls[1]).has('scope')).toBe(false)
      expect(bodyOf(endpoint.mock.calls[1]).get('refresh_token')).toBe('rt-1')
      expect(bodyOf(endpoint.mock.calls[1]).get('client_id')).toBe('c1')
    })

    it('Scenario: once refused, later refreshes leave the scope off without asking again', async () => {
      const provider = new NodeOAuthClientProvider({
        ...options,
        staticOAuthClientMetadata: { scope: 'mcp_api refresh_token offline_access' } as any,
      })
      const endpoint = salesforce()
      await provider.coordinateTokenRequests(endpoint as any)(tokenEndpoint, await sdkRefresh(provider))
      endpoint.mockClear()

      const response = await provider.coordinateTokenRequests(endpoint as any)(tokenEndpoint, await sdkRefresh(provider))

      expect(response.status).toBe(200)
      expect(endpoint).toHaveBeenCalledTimes(1)
      expect(bodyOf(endpoint.mock.calls[0]).has('scope')).toBe(false)
    })

    it('Scenario: the proactive refresh is sent again without scope, and succeeds', async () => {
      withClient(
        { client_id: 'c1', redirect_uris: [] },
        { access_token: 'stale', refresh_token: 'rt-1', token_type: 'Bearer', expires_in: 3600, expires_at: Date.now() - 1000 },
      )
      const provider = new NodeOAuthClientProvider({
        ...options,
        staticOAuthClientMetadata: { scope: 'mcp_api refresh_token offline_access' } as any,
      })
      const endpoint = salesforce()
      // Stands in for the SDK's refreshAuthorization: build the request with the hook, send it with the fetch it was given
      mockRefresh.mockImplementation(async (_url: unknown, { fetchFn }: any) => {
        const response = await fetchFn(tokenEndpoint, await sdkRefresh(provider))
        return response.json()
      })
      vi.stubGlobal('fetch', endpoint)

      const refreshed = await provider.tokens()

      expect(refreshed?.access_token).toBe('at-2')
      expect(endpoint).toHaveBeenCalledTimes(2)
      expect(bodyOf(endpoint.mock.calls[1]).has('scope')).toBe(false)
    })

    it('Scenario: the proactive refresh goes out on the global fetch, not the one that carries the MCP headers', async () => {
      withClient(
        { client_id: 'c1', redirect_uris: [] },
        { access_token: 'stale', refresh_token: 'rt-1', token_type: 'Bearer', expires_in: 3600, expires_at: Date.now() - 1000 },
      )
      const mcpFetch = vi.fn(async () => json(200, issued))
      const provider = new NodeOAuthClientProvider({ ...options, fetchFn: mcpFetch as any })
      const endpoint = vi.fn(async () => json(200, issued))
      mockRefresh.mockImplementation(async (_url: unknown, { fetchFn }: any) =>
        (await fetchFn(tokenEndpoint, await sdkRefresh(provider))).json(),
      )
      vi.stubGlobal('fetch', endpoint)

      await provider.tokens()

      // --header values (Authorization, API keys) belong to the MCP server, not to the authorization server
      expect(endpoint).toHaveBeenCalledTimes(1)
      expect(mcpFetch).not.toHaveBeenCalled()
    })

    it('Scenario: a retry the server refuses too leaves the scope on later refreshes', async () => {
      const provider = new NodeOAuthClientProvider({ ...options, staticOAuthClientMetadata: { scope: 'openid api://app/read' } as any })
      const endpoint = vi.fn(async () => json(400, { error: 'invalid_request' }))

      const response = await provider.coordinateTokenRequests(endpoint as any)(tokenEndpoint, await sdkRefresh(provider))

      // Both requests were refused, so the refusal was not about the scope; the retry's answer is the one returned
      expect(response.status).toBe(400)
      expect(endpoint).toHaveBeenCalledTimes(2)
      expect(bodyOf(endpoint.mock.calls[1]).has('scope')).toBe(false)
      expect(((await sdkRefresh(provider)).body as URLSearchParams).get('scope')).toBe('openid api://app/read')
    })

    it('Scenario: a server that needs the scope, as Entra does, still gets it and is asked once', async () => {
      const provider = new NodeOAuthClientProvider({ ...options, staticOAuthClientMetadata: { scope: 'openid api://app/read' } as any })
      const endpoint = entra()

      const response = await provider.coordinateTokenRequests(endpoint as any)(tokenEndpoint, await sdkRefresh(provider))

      expect(response.status).toBe(200)
      expect(endpoint).toHaveBeenCalledTimes(1)
      expect(bodyOf(endpoint.mock.calls[0]).get('scope')).toBe('openid api://app/read')
      // Nothing was refused, so nothing is remembered
      expect((await sdkRefresh(provider)).body).toSatisfy((body: URLSearchParams) => body.get('scope') === 'openid api://app/read')
    })

    it('Scenario: an invalid_request that is not about the scope is not retried when no scope was sent', async () => {
      const provider = new NodeOAuthClientProvider({
        ...options,
        protectedResourceMetadata: { resource: 'https://example.com', scopes_supported: [] } as any,
      })
      const endpoint = vi.fn(async () => json(400, { error: 'invalid_request' }))

      const response = await provider.coordinateTokenRequests(endpoint as any)(tokenEndpoint, await sdkRefresh(provider))

      expect(response.status).toBe(400)
      expect(endpoint).toHaveBeenCalledTimes(1)
    })

    it('Scenario: a refusal other than invalid_request or invalid_scope is passed on as it came', async () => {
      const provider = new NodeOAuthClientProvider({ ...options, staticOAuthClientMetadata: { scope: 'openid' } as any })
      const endpoint = vi.fn(async () => json(400, { error: 'invalid_grant' }))

      const response = await provider.coordinateTokenRequests(endpoint as any)(tokenEndpoint, await sdkRefresh(provider))

      expect(response.status).toBe(400)
      await expect(response.json()).resolves.toMatchObject({ error: 'invalid_grant' })
      expect(endpoint).toHaveBeenCalledTimes(1)
    })

    // DataForSEO answers any refresh that carries `scope` with invalid_scope (data.dataforseo.com/oauth/token)
    const dataforseo = () =>
      vi.fn(async (_url: unknown, init?: RequestInit) =>
        (init!.body as URLSearchParams).has('scope')
          ? json(400, { error: 'invalid_scope', error_description: 'The requested scope is invalid, unknown, or malformed' })
          : json(200, issued),
      )

    it('Scenario: a refresh refused as invalid_scope is sent again without scope, and later ones leave it off', async () => {
      const provider = new NodeOAuthClientProvider({ ...options, staticOAuthClientMetadata: { scope: 'api' } as any })
      const endpoint = dataforseo()

      const response = await provider.coordinateTokenRequests(endpoint as any)(tokenEndpoint, await sdkRefresh(provider))

      expect(response.status).toBe(200)
      await expect(response.json()).resolves.toMatchObject({ access_token: 'at-2' })
      expect(endpoint).toHaveBeenCalledTimes(2)
      expect(bodyOf(endpoint.mock.calls[0]).get('scope')).toBe('api')
      expect(bodyOf(endpoint.mock.calls[1]).has('scope')).toBe(false)
      expect(bodyOf(endpoint.mock.calls[1]).get('refresh_token')).toBe('rt-1')

      endpoint.mockClear()
      const again = await provider.coordinateTokenRequests(endpoint as any)(tokenEndpoint, await sdkRefresh(provider))

      expect(again.status).toBe(200)
      expect(endpoint).toHaveBeenCalledTimes(1)
      expect(bodyOf(endpoint.mock.calls[0]).has('scope')).toBe(false)
    })

    it('Scenario: invalid_scope on a refresh that sent no scope is not retried', async () => {
      const provider = new NodeOAuthClientProvider({
        ...options,
        protectedResourceMetadata: { resource: 'https://example.com', scopes_supported: [] } as any,
      })
      const endpoint = vi.fn(async () => json(400, { error: 'invalid_scope' }))

      const response = await provider.coordinateTokenRequests(endpoint as any)(tokenEndpoint, await sdkRefresh(provider))

      expect(response.status).toBe(400)
      expect(endpoint).toHaveBeenCalledTimes(1)
    })

    it('Scenario: a 4xx refresh refusal the SDK would treat as fatal is translated to invalid_grant with the original cause (issue #396)', async () => {
      const provider = new NodeOAuthClientProvider({
        ...options,
        protectedResourceMetadata: { resource: 'https://example.com', scopes_supported: [] } as any,
      })
      const endpoint = vi.fn(async () =>
        json(400, {
          error: 'invalid_request',
          error_description: 'scope parameter not supported',
          error_uri: 'https://as.example.com/docs/errors',
        }),
      )

      const response = await provider.coordinateTokenRequests(endpoint as any)(tokenEndpoint, await sdkRefresh(provider))

      expect(response.status).toBe(400)
      await expect(response.json()).resolves.toEqual({
        error: 'invalid_grant',
        error_description: 'invalid_request: scope parameter not supported',
        error_uri: 'https://as.example.com/docs/errors',
      })
    })

    it('Scenario: invalid_client and unauthorized_client pass through untouched so the SDK also clears client credentials', async () => {
      for (const error of ['invalid_client', 'unauthorized_client']) {
        const provider = new NodeOAuthClientProvider(options)
        const endpoint = vi.fn(async () => json(400, { error, error_description: 'client rejected' }))

        const response = await provider.coordinateTokenRequests(endpoint as any)(tokenEndpoint, await sdkRefresh(provider))

        expect(response.status).toBe(400)
        await expect(response.json()).resolves.toEqual({ error, error_description: 'client rejected' })
      }
    })

    it('Scenario: transient refresh errors (429, 5xx, temporarily_unavailable) pass through untouched', async () => {
      const cases = [
        { status: 429, body: { error: 'too_many_requests', error_description: 'slow down' } },
        { status: 400, body: { error: 'temporarily_unavailable', error_description: 'try later' } },
        { status: 503, body: { error: 'temporarily_unavailable', error_description: 'maintenance' } },
        { status: 500, body: { error: 'server_error', error_description: 'boom' } },
      ]
      for (const { status, body } of cases) {
        const provider = new NodeOAuthClientProvider(options)
        const endpoint = vi.fn(async () => json(status, body))

        const response = await provider.coordinateTokenRequests(endpoint as any)(tokenEndpoint, await sdkRefresh(provider))

        expect(response.status).toBe(status)
        await expect(response.json()).resolves.toEqual(body)
      }
    })
  })
})

describe('NodeOAuthClientProvider - a sign-in loop that never reaches a token', () => {
  const options: OAuthProviderOptions = {
    serverUrl: 'https://example.com/mcp',
    callbackPort: 8080,
    host: 'localhost',
    serverUrlHash: 'test-hash',
  }

  beforeEach(() => {
    vi.mocked(mcpAuthConfig.readJsonFile).mockResolvedValue(undefined as any)
  })

  it('Scenario: Stop opening browser tabs once it is clear the sign-ins are not completing', async () => {
    // Given a reconnect loop that fails before any token is issued, so the token brake - which
    // counts tokens written - never accumulates anything to fire on (issue #352)
    const provider = new NodeOAuthClientProvider(options)
    const authorize = () => provider.redirectToAuthorization(new URL('https://auth.example.com/authorize?client_id=c1'))

    // Five sign-ins is already more than a person starts in half a minute
    for (let attempt = 0; attempt < 5; attempt++) {
      await authorize()
    }

    // Then the next one stops rather than opening another tab
    await expect(authorize()).rejects.toThrow('none of which completed')
  })
})

describe('NodeOAuthClientProvider - a sign-in loop paced by keep-alive', () => {
  const options: OAuthProviderOptions = {
    serverUrl: 'https://example.com/mcp',
    callbackPort: 8080,
    host: 'localhost',
    serverUrlHash: 'test-hash',
  }
  const start = Date.parse('2026-11-22T00:00:00Z')

  const authorize = (provider: NodeOAuthClientProvider) =>
    provider.redirectToAuthorization(new URL('https://auth.example.com/authorize?client_id=c1'))
  const at = (provider: NodeOAuthClientProvider, elapsedMs: number) => {
    vi.setSystemTime(new Date(start + elapsedMs))
    return authorize(provider)
  }
  /** What the browser opener was given, and when, standing in for the tabs that would have opened. */
  let openedAt: number[]
  /** A helper that exits cleanly once its exit is watched, so opening counts as a success. */
  const helperThatOpens = () => {
    const child = new EventEmitter()
    child.on('newListener', (added) => {
      if (added === 'exit') queueMicrotask(() => child.emit('exit', 0))
    })
    return child
  }

  beforeEach(async () => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date(start))
    vi.mocked(mcpAuthConfig.readJsonFile).mockResolvedValue(undefined as any)
    vi.mocked(mcpAuthConfig.writeJsonFile).mockResolvedValue(undefined as any)
    vi.mocked(mcpAuthConfig.deleteConfigFile).mockResolvedValue(undefined as any)
    vi.mocked(log).mockClear()
    openedAt = []
    const { default: open } = await import('open')
    vi.mocked(open).mockReset()
    vi.mocked(open).mockImplementation(async () => {
      openedAt.push(Date.now())
      return helperThatOpens() as any
    })
  })

  afterEach(() => {
    vi.useRealTimers()
    vi.clearAllMocks()
  })

  it('Scenario: A 401 every keep-alive interval stops opening tabs, and keeps printing the URL', async () => {
    // Given a sign-in that nobody completes, asked for by a keep-alive ping every 30 s (issue #401):
    // the storm brake only ever sees one start in its window, so it never fires on its own
    const provider = new NodeOAuthClientProvider(options)

    for (let elapsed = 0; elapsed <= 5 * 60_000; elapsed += 30_000) {
      await at(provider, elapsed)
    }

    // Then only a few tabs open, minutes apart, instead of one per ping
    expect(openedAt).toEqual([start, start + 2 * 60_000, start + 4 * 60_000])

    // And the URL is still printed on every attempt, for whoever wants to sign in by hand
    const printed = vi.mocked(log).mock.calls.filter(([message]) => String(message).includes('Please authorize this client by visiting'))
    expect(printed).toHaveLength(11)
    expect(vi.mocked(log).mock.calls.some(([message]) => String(message).includes('Not opening another sign-in tab'))).toBe(true)
  })

  it('Scenario: A completed sign-in refills the budget for a later lapse', async () => {
    // Given the reminders for one lapse have all gone unanswered
    const provider = new NodeOAuthClientProvider(options)
    await at(provider, 0)
    await at(provider, 2 * 60_000)
    await at(provider, 4 * 60_000)
    await at(provider, 4 * 60_000 + 20_000)
    expect(openedAt).toHaveLength(3)

    // When the user finishes the sign-in one of those tabs was for
    vi.setSystemTime(new Date(start + 5 * 60_000))
    await provider.saveTokens({ access_token: 'fresh', token_type: 'Bearer', expires_in: 3600 })

    // Then the next lapse gets its reminders again
    await at(provider, 6 * 60_000)
    await at(provider, 8 * 60_000)
    expect(openedAt).toHaveLength(5)
  })

  it('Scenario: A new process still opens the first tab as soon as it is needed', async () => {
    const provider = new NodeOAuthClientProvider(options)

    await at(provider, 0)

    expect(openedAt).toEqual([start])
  })
})

describe('Feature: Re-saving a stored token keeps its expiry', () => {
  const options: OAuthProviderOptions = {
    serverUrl: 'https://example.com',
    callbackPort: 8080,
    host: 'localhost',
    serverUrlHash: 'test-hash',
  }
  let writeJsonFile: any

  beforeEach(() => {
    writeJsonFile = vi.mocked(mcpAuthConfig.writeJsonFile)
    vi.mocked(mcpAuthConfig.readJsonFile).mockResolvedValue(undefined)
    writeJsonFile.mockResolvedValue(undefined)
    vi.mocked(mcpAuthConfig.deleteConfigFile).mockResolvedValue(undefined)
  })

  afterEach(() => {
    vi.clearAllMocks()
  })

  const savedTokens = () => writeJsonFile.mock.calls.find((call: any[]) => call[1] === 'tokens.json')[2]

  it('Scenario: A freshly issued token gets an absolute expiry computed from expires_in', async () => {
    const provider = new NodeOAuthClientProvider(options)
    const before = Date.now()

    await provider.saveTokens({ access_token: 'at', token_type: 'Bearer', expires_in: 3600 })

    expect(savedTokens().expires_at).toBeGreaterThanOrEqual(before + 3600 * 1000)
    expect(savedTokens().expires_at).toBeLessThanOrEqual(Date.now() + 3600 * 1000)
  })

  it('Scenario: A token read back from disk keeps the expiry it was stored with', async () => {
    // Given a token that lapsed an hour ago, saved again the way the SDK does when it stamps the issuer
    const provider = new NodeOAuthClientProvider(options)
    const lapsed = Date.now() - 3600 * 1000

    await provider.saveTokens({
      access_token: 'at',
      token_type: 'Bearer',
      expires_in: 604800,
      expires_at: lapsed,
      issuer: 'https://as.example',
    })

    // Then it is still lapsed - not good for another week - and the issuer stamp is kept
    expect(savedTokens().expires_at).toBe(lapsed)
    expect(savedTokens().issuer).toBe('https://as.example')
  })

  it('Scenario: The issuer survives a round trip through the stored-token schema', () => {
    const parsed = OAuthTokensWithExpiresAtSchema.parse({
      access_token: 'at',
      token_type: 'Bearer',
      expires_in: 3600,
      issuer: 'https://as.example',
    })

    expect(parsed.issuer).toBe('https://as.example')
  })
})
