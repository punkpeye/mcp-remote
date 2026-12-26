import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const mocked = vi.hoisted(() => {
  const completeAuthorization = vi.fn()
  const finishAuth = vi.fn()
  const useAuthorizationState = vi.fn()
  const initializeAuth = vi.fn()
  const release = vi.fn()
  const createLazyAuthCoordinator = vi.fn(() => ({ initializeAuth, release }))
  return {
    completeAuthorization,
    finishAuth,
    useAuthorizationState,
    initializeAuth,
    release,
    createLazyAuthCoordinator,
    remoteTransport: { finishAuth } as { finishAuth?: typeof finishAuth },
    reauthorize: undefined as (() => Promise<void>) | undefined,
    providerOptions: undefined as { ensureCallbackServer?: () => Promise<{ skipBrowserAuth: boolean }> } | undefined,
    cliFlags: {} as Record<string, boolean>,
    watchStdinClose: vi.fn(() => ({ handOff: vi.fn() })),
    setupSignalHandlers: vi.fn(),
  }
})

vi.mock('@modelcontextprotocol/client', () => ({ createFetchWithInit: vi.fn(() => vi.fn()) }))
vi.mock('@modelcontextprotocol/server/stdio', () => ({
  StdioServerTransport: class {
    start = vi.fn().mockResolvedValue(undefined)
  },
}))
vi.mock('./lib/node-oauth-client-provider', () => ({
  NodeOAuthClientProvider: class {
    useAuthorizationState = mocked.useAuthorizationState
    constructor(options: unknown) {
      mocked.providerOptions = options as typeof mocked.providerOptions
    }
  },
}))
vi.mock('./lib/stdin-watch', () => ({ watchStdinClose: mocked.watchStdinClose }))
vi.mock('./lib/coordination', () => ({
  createLazyAuthCoordinator: mocked.createLazyAuthCoordinator,
  hasUsableTokens: vi.fn().mockResolvedValue(true),
  serverIssuesAuthChallenge: vi.fn(),
}))
vi.mock('./lib/utils', () => ({
  parseCommandLineArgs: vi.fn(async () => ({
    serverUrl: 'https://mcp.example.com/mcp',
    callbackPath: '/custom/callback',
    callbackPort: 3600,
    specifiedPort: 3600,
    headers: {},
    authTimeoutMs: 1000,
    serverUrlHash: 'proxy-completion',
    authSuccessUrl: 'https://app.example.com/cli-connected',
    bindHost: '0.0.0.0',
    ...mocked.cliFlags,
  })),
  closeRemoteTransport: vi.fn(),
  connectToRemoteServer: vi.fn(async () => mocked.remoteTransport),
  discoverOAuthServerInfo: vi.fn().mockResolvedValue({ authorizationServerUrl: 'https://issuer.example.com' }),
  mcpProxy: vi.fn((options: { reauthorize: () => Promise<void> }) => {
    mocked.reauthorize = options.reauthorize
  }),
  setupSignalHandlers: mocked.setupSignalHandlers,
  fetchWithMcpHeaders: vi.fn(),
  forgetRejectedAuthorization: vi.fn(),
  debugLog: vi.fn(),
  log: vi.fn(),
}))

describe('proxy OAuth browser completion', () => {
  beforeEach(async () => {
    vi.resetModules()
    vi.clearAllMocks()
    mocked.reauthorize = undefined
    mocked.remoteTransport = { finishAuth: mocked.finishAuth }
    mocked.finishAuth.mockReset().mockResolvedValue(undefined)
    mocked.useAuthorizationState.mockReset()
    mocked.initializeAuth.mockResolvedValue({
      actualPort: 3600,
      server: {},
      skipBrowserAuth: false,
      waitForAuthCode: async () => ({
        code: 'mid-session-code',
        state: 'mid-session-state',
        iss: 'https://issuer.example.com',
        completeAuthorization: mocked.completeAuthorization,
      }),
    })
    await import('./proxy')
    await vi.waitUntil(() => mocked.reauthorize !== undefined)
  })

  it('forwards the CLI options without changing the callback path or port', () => {
    expect(mocked.createLazyAuthCoordinator).toHaveBeenCalledWith(
      'proxy-completion',
      '/custom/callback',
      3600,
      expect.anything(),
      1000,
      true,
      'https://app.example.com/cli-connected',
      '0.0.0.0',
    )
  })

  it('completes a mid-session browser response only after tokens have been exchanged', async () => {
    let finishExchange!: () => void
    mocked.finishAuth.mockImplementation(
      () =>
        new Promise<void>((resolve) => {
          finishExchange = resolve
        }),
    )
    const reauthorizing = mocked.reauthorize!()
    await vi.waitFor(() => expect(finishExchange).toBeDefined())
    expect(mocked.completeAuthorization).not.toHaveBeenCalled()
    expect(mocked.useAuthorizationState).toHaveBeenCalledWith('mid-session-state')
    expect(mocked.finishAuth).toHaveBeenCalledWith('mid-session-code', 'https://issuer.example.com')
    finishExchange()
    await reauthorizing
    expect(mocked.completeAuthorization).toHaveBeenCalledExactlyOnceWith(true)
  })

  it('fails the browser response when the mid-session exchange rejects', async () => {
    mocked.finishAuth.mockRejectedValue(new Error('invalid grant'))
    await expect(mocked.reauthorize!()).rejects.toThrow('invalid grant')
    expect(mocked.completeAuthorization).toHaveBeenCalledExactlyOnceWith(false)
  })

  it('fails the browser response when state validation rejects', async () => {
    mocked.useAuthorizationState.mockImplementation(() => {
      throw new Error('invalid state')
    })
    await expect(mocked.reauthorize!()).rejects.toThrow('invalid state')
    expect(mocked.finishAuth).not.toHaveBeenCalled()
    expect(mocked.completeAuthorization).toHaveBeenCalledExactlyOnceWith(false)
  })

  it('fails the browser response if the active transport cannot exchange a code', async () => {
    delete mocked.remoteTransport.finishAuth
    await expect(mocked.reauthorize!()).rejects.toThrow('cannot complete an authorization')
    expect(mocked.completeAuthorization).toHaveBeenCalledExactlyOnceWith(false)
  })

  it('leaves follower authentication to the owner without waiting for a code', async () => {
    const waitForAuthCode = vi.fn()
    mocked.initializeAuth.mockResolvedValue({ actualPort: 3600, server: {}, skipBrowserAuth: true, waitForAuthCode })
    await mocked.reauthorize!()
    expect(waitForAuthCode).not.toHaveBeenCalled()
    expect(mocked.completeAuthorization).not.toHaveBeenCalled()
  })

  it('gives the callback port back after a mid-session sign-in, owned or followed', async () => {
    mocked.release.mockClear()
    await mocked.reauthorize!()
    expect(mocked.release).toHaveBeenCalledTimes(1)

    mocked.initializeAuth.mockResolvedValue({ actualPort: 3600, server: {}, skipBrowserAuth: true, waitForAuthCode: vi.fn() })
    await mocked.reauthorize!()
    expect(mocked.release).toHaveBeenCalledTimes(2)
  })

  it('starts the callback listener before the browser is opened (issue #398)', async () => {
    // Given a proxy that has not bound a callback port yet
    mocked.initializeAuth.mockClear()

    // When the SDK asks the provider to open a browser sign-in from inside its 401 handling
    const verdict = await mocked.providerOptions!.ensureCallbackServer!()

    // Then the listener that receives the code is already bound, and the coordination verdict
    // travels back so a follower does not open a second tab
    expect(mocked.initializeAuth).toHaveBeenCalledTimes(1)
    expect(verdict).toEqual({ skipBrowserAuth: false })
  })

  it('tells the provider to keep the tab shut when a sibling owns the sign-in', async () => {
    mocked.initializeAuth.mockResolvedValue({ actualPort: 3600, server: {}, skipBrowserAuth: true, waitForAuthCode: vi.fn() })

    await expect(mocked.providerOptions!.ensureCallbackServer!()).resolves.toEqual({ skipBrowserAuth: true })
  })
})

describe('watching stdin while the proxy starts', () => {
  afterEach(() => {
    mocked.cliFlags = {}
  })

  /** Starts the proxy with the given flags and waits until it is running */
  async function start(flags: Record<string, boolean> = {}) {
    vi.resetModules()
    vi.clearAllMocks()
    mocked.cliFlags = flags
    await import('./proxy')
    await vi.waitFor(() => expect(mocked.setupSignalHandlers).toHaveBeenCalled())
  }

  it('watches through a browser sign-in, which binds the callback port, and hands stdin back', async () => {
    await start()

    expect(mocked.watchStdinClose).toHaveBeenCalledTimes(1)
    expect(mocked.watchStdinClose.mock.results[0].value.handOff).toHaveBeenCalledTimes(1)
  })

  // Cron and CI runners start a process on a pipe that is already closed. Watched, a headless
  // sign-in - or a --no-oauth connection check - would exit 0 before it began
  it.each(['useDeviceCode', 'useClientCredentials', 'noOAuth'])(
    'leaves stdin alone with %s, which binds no callback port',
    async (flag) => {
      await start({ [flag]: true })

      expect(mocked.watchStdinClose).not.toHaveBeenCalled()
    },
  )
})
