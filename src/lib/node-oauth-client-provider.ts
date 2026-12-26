import { z } from 'zod'
import {
  OAuthClientInformationFullSchema,
  OAuthMetadataSchema,
  OAuthProtectedResourceMetadataSchema,
  OAuthTokensSchema,
  OpenIdProviderDiscoveryMetadataSchema,
} from '@modelcontextprotocol/core'
import {
  auth,
  OAuthError,
  OAuthErrorCode,
  refreshAuthorization,
  selectClientAuthMethod,
  selectResourceURL,
} from '@modelcontextprotocol/client'
import type {
  FetchLike,
  OAuthClientInformation,
  OAuthClientInformationContext,
  OAuthClientInformationFull,
  OAuthClientProvider,
  OAuthDiscoveryState,
  OAuthTokens,
  StoredOAuthClientInformation,
} from '@modelcontextprotocol/client'
import { type OAuthProviderOptions, type StaticOAuthClientInformationFull, type StaticOAuthClientMetadata } from './types'
import {
  readJsonFile,
  writeJsonFile,
  readTextFile,
  writeTextFile,
  deleteConfigFile,
  deleteJsonFileIf,
  deleteStaleConfigFiles,
  acquireConfigLease,
  readConfigLease,
  releaseConfigLease,
} from './mcp-auth-config'
import { openBrowser } from './open-browser'
import { authorizeWithClientCredentials } from './client-credentials'
import { log, debugLog, buildRedirectUrl, MCP_REMOTE_VERSION } from './utils'
import { sanitizeUrl } from 'strict-url-sanitise'
import { createHash, randomUUID } from 'node:crypto'
import { fetchAuthorizationServerMetadata, type AuthorizationServerMetadata } from './authorization-server-metadata'
import { getAuthorizationServerUrl, type ProtectedResourceMetadata } from './protected-resource-metadata'
import {
  applyClientAuthentication,
  authorizeWithDeviceCode,
  supportsDeviceAuthorization,
  DEVICE_CODE_GRANT_TYPE,
} from './device-authorization'

/**
 * The OAuth token response only carries the relative `expires_in`, which is
 * useless once persisted to disk. We extend the SDK token schema with an
 * absolute `expires_at` timestamp so later reads can detect imminent expiry
 * and refresh proactively. The base schema uses `.strip()`, which would
 * otherwise drop `expires_at` on read, so we parse and serialize tokens with
 * this extended schema instead.
 */
type OAuthTokensWithExpiresAt = OAuthTokens & {
  expires_at?: number
  /** The scope this client asked for when the token was obtained. See {@link scopeRequestChanged}. */
  requested_scope?: string
  /**
   * The authorization server the tokens came from. The SDK stamps it onto a stored token that
   * lacks it and saves the result, so it has to survive the round trip through this schema -
   * otherwise every sign-in begins by re-saving the same token.
   */
  issuer?: string
}

/**
 * The surface this package asks of the stored-token schema.
 *
 * Annotated rather than inferred because the declaration build cannot name an inferred zod type
 * without reaching into zod's own internal paths and refuses to emit one (TS2742) - and naming the
 * zod type itself is what sends that build out of memory.
 */
type TokenStoreSchema = {
  parse(value: unknown): OAuthTokensWithExpiresAt
  parseAsync(value: unknown): Promise<OAuthTokensWithExpiresAt>
}

export const OAuthTokensWithExpiresAtSchema: TokenStoreSchema = OAuthTokensSchema.extend({
  expires_at: z.coerce.number().optional(),
  requested_scope: z.string().optional(),
  issuer: z.string().optional(),
})

/**
 * The discovery document the SDK hands {@link NodeOAuthClientProvider.saveDiscoveryState} has
 * already been validated - as RFC 8414 or OIDC discovery - so the file is read back under those
 * same two shapes. Anything else on disk is treated as absent and discovered fresh.
 */
const DiscoveryStateSchema = z.looseObject({
  authorizationServerUrl: z.string(),
  resourceMetadataUrl: z.string().optional(),
  authorizationServerMetadata: z.union([OAuthMetadataSchema, OpenIdProviderDiscoveryMetadataSchema]).optional(),
  resourceMetadata: OAuthProtectedResourceMetadataSchema.optional(),
})

/**
 * {@link OAuthClientInformationFull} as persisted on disk. The SDK stamps the authorization
 * server's `issuer` onto the registration it saves (SEP-2352) and reads it back to check the
 * stored client still names that server, so the stamp has to survive the schema - without it the
 * SDK reports "no 'issuer' stamp" and re-saves the registration on every sign-in.
 */
const ClientInformationStoreSchema = OAuthClientInformationFullSchema.extend({
  issuer: z.string().optional(),
})

const FALLBACK_SCOPE = 'openid email profile'

/** The shape of the state we issue, and the only shape accepted into a config filename. */
const ISSUED_STATE = /^[A-Za-z0-9-]{1,64}$/

const CODE_VERIFIER_PREFIX = 'code_verifier_'

/**
 * How many access tokens may be issued inside {@link TOKEN_STORM_WINDOW_MS} before this client
 * stops going back for more.
 *
 * Set well above any legitimate cadence. A token lives minutes at least, and the handful of
 * refreshes a burst of concurrent requests can trigger is nowhere near this. Reaching it means
 * something is exchanging tokens in a loop rather than because one expired.
 */
const TOKEN_STORM_LIMIT = 20
const TOKEN_STORM_WINDOW_MS = 30_000

/**
 * How many browser sign-ins may be started inside {@link TOKEN_STORM_WINDOW_MS} before this client
 * stops asking for another.
 *
 * Counted separately from the token brake above, and for the case that one cannot see: a loop where
 * the sign-in never completes writes no tokens at all, so nothing accumulates for that brake to
 * catch, and the user watches tab after tab open instead (issue #352). Low, because a sign-in is a
 * human action - even a handful in half a minute is already a loop, not a person.
 */
const AUTHORIZATION_STORM_LIMIT = 5

/**
 * How many automatic sign-ins may go unanswered before this client stops opening browser tabs.
 *
 * The brake above is sized for a loop that spins: five redirects inside half a minute. A loop paced
 * by the keep-alive ping runs on a slower clock - one 401 every 30 s - so it never puts two starts
 * in the same window and the brake never fires, while a tab still opens for every ping (issue #401:
 * about 1,700 of them over two days).
 *
 * The tab is a reminder, not the only way in - the URL is printed for every attempt - so once a few
 * reminders have gone unanswered another tab adds nothing. The budget is refilled by a sign-in that
 * completes, which is what makes the tabs answered; see {@link saveTokens}.
 */
const UNANSWERED_SIGN_IN_LIMIT = 3

/**
 * The least time between two automatic sign-ins while an earlier one is still unanswered.
 *
 * Only has to be slower than the loop that opened the earlier one; the default keep-alive ping sets
 * that at 30 s. A couple of minutes also covers how long a person reasonably needs to finish the
 * sign-in a tab has just brought up.
 */
const UNANSWERED_SIGN_IN_GAP_MS = 2 * 60 * 1000

/** Treat a token about to expire as expired, rather than sending one that will 401 in transit. */
const TOKEN_EXPIRY_MARGIN_MS = 60_000

/** The lease that keeps a rotating refresh token to one use per host. See {@link refreshOncePerHost}. */
const REFRESH_LEASE_FILE = 'refresh_in_progress.json'

/**
 * Where the authorization-server discovery behind a redirect survives for the callback leg, one
 * file per flow like the verifier it travels with.
 */
const DISCOVERY_STATE_PREFIX = 'discovery_state_'

/**
 * How long an instance may hold the refresh lease.
 *
 * Only ever reached by an instance that is alive and stuck, since one that died is spotted by pid
 * and its lease taken at once. So this is sized for the slowest token request worth waiting on
 * rather than for how quickly an abandoned lease should be noticed.
 */
const REFRESH_LEASE_MS = 30_000
const REFRESH_POLL_MS = 200

/**
 * How long the SDK's refresh waits for the refresh lease before going ahead without it.
 *
 * Twice {@link REFRESH_LEASE_MS}: an owner that is alive but stuck loses the lease after one, and
 * a queue of instances each taking a turn needs some of the other. Running out means the lease
 * cannot be had at all - a lease path that cannot be cleared, say - and a refresh that never goes
 * out would fail every request instead.
 */
const REFRESH_LEASE_WAIT_MS = 2 * REFRESH_LEASE_MS

/**
 * The token endpoint's answers after which the refresh token it was sent is dead for good, and the
 * token carrying it is what a request to discard the tokens means. See `discardRefusedTokens`.
 */
const REFUSING_ERRORS: ReadonlySet<string> = new Set([
  OAuthErrorCode.InvalidGrant,
  OAuthErrorCode.InvalidClient,
  OAuthErrorCode.UnauthorizedClient,
])

/**
 * Refresh error codes the SDK already handles on its own (by discarding credentials, retrying with
 * a DPoP nonce, or falling back to sign-in) or that describe a transient condition rather than a
 * refusal of the refresh grant itself. Any other 4xx OAuth error on a `refresh_token` grant is
 * rethrown by `auth()` as fatal, stranding the user on stale tokens until they delete them by hand
 * (issue #396).
 */
const PASS_THROUGH_REFRESH_ERRORS: ReadonlySet<string> = new Set([
  OAuthErrorCode.InvalidGrant,
  OAuthErrorCode.InvalidClient,
  OAuthErrorCode.UnauthorizedClient,
  OAuthErrorCode.InvalidDpopProof,
  OAuthErrorCode.UseDpopNonce,
  OAuthErrorCode.ServerError,
  OAuthErrorCode.TemporarilyUnavailable,
  OAuthErrorCode.TooManyRequests,
])

/** How many refused credentials an instance remembers. A handful are refused in a whole run. */
const REFUSALS_REMEMBERED = 16

/** Stands in for a lease when the store cannot be written at all. See {@link takeRefreshLease}. */
const UNCOORDINATED = ''

/** How long a flow may still be in progress, and its verifier still needed. */
const ABANDONED_FLOW_AGE_MS = 10 * 60 * 1000

/**
 * How long concurrent demands for authorization count as one sign-in rather than several.
 *
 * A server that answers some requests unauthenticated but 401s others - spec-legal, and what
 * pre-auth tool discovery looks like - makes several transport arms enter `auth()` at once: the
 * standalone GET stream, the fallback probe's stream, and the request that was actually refused.
 *
 * It only has to span how far apart those arms reach `state()`, which is the width of one connect
 * burst - milliseconds once discovery is memoized, seconds at worst if each arm is still waiting
 * on its own registration round trip. Deliberately kept well inside the default `--auth-timeout`
 * of 30s, so an abandoned flow always stops holding the window before the sign-in it belongs to
 * times out, rather than after. A finished flow closes it sooner still (see {@link saveTokens}).
 */
const CONCURRENT_FLOW_WINDOW_MS = 10_000

/** The individual scope tokens of a space-delimited `scope` value (RFC 6749 section 3.3). */
function splitScope(scope: string): string[] {
  return scope.split(/\s+/).filter(Boolean)
}

/** Entra ID's `<resource>/.default`, which stands for every permission the app has on that resource. */
function isDefaultScope(scope: string): boolean {
  return scope.toLowerCase().endsWith('/.default')
}

/**
 * The S256 challenge the SDK derives from a verifier.
 *
 * Recomputed here so a redirect can be matched back to the flow that produced it: the
 * authorization URL carries the challenge, and that is the only thing linking it to one of
 * several concurrent flows. See {@link NodeOAuthClientProvider.ownsPendingFlow}.
 */
function codeChallengeFor(codeVerifier: string): string {
  return createHash('sha256').update(codeVerifier).digest('base64url')
}

/**
 * The token endpoint authentication methods this client can actually perform, best first.
 * See {@link NodeOAuthClientProvider.getTokenEndpointAuthMethod}.
 */
const TOKEN_ENDPOINT_AUTH_METHOD_PREFERENCE = ['none', 'client_secret_post', 'client_secret_basic']

type ClientRegistrationSource = 'cached-dynamic' | 'fresh-dynamic' | 'static' | 'client-id-metadata-document' | undefined

/**
 * Reads the `exp` claim off a JWT, as a millisecond timestamp.
 *
 * Deliberately no signature check: this decides when to renew a credential we already hold, not
 * whether to trust one that arrived. Verifying is the resource server's job.
 */
function jwtExpiresAt(token: string): number | undefined {
  const payload = token.split('.')[1]
  if (!payload) return undefined

  try {
    const { exp } = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'))
    return typeof exp === 'number' ? exp * 1000 : undefined
  } catch {
    return undefined
  }
}

function staleClientRegistrationError(value: unknown): OAuthError | undefined {
  if (!value || typeof value !== 'object') {
    return undefined
  }

  const response = value as Record<string, unknown>
  const message =
    typeof response.error_description === 'string' ? response.error_description : 'Cached OAuth client registration is no longer valid'
  if (response.error === OAuthErrorCode.InvalidClient) {
    return new OAuthError(OAuthErrorCode.InvalidClient, message)
  }
  if (response.error === OAuthErrorCode.UnauthorizedClient) {
    return new OAuthError(OAuthErrorCode.UnauthorizedClient, message)
  }
  return undefined
}

/**
 * The form parameters of a token request, if that is what a request is: a form-encoded POST, as
 * the SDK sends to the token endpoint. An MCP message is JSON, and never one.
 */
function tokenRequestParams(init: RequestInit | undefined): URLSearchParams | undefined {
  if (init?.method?.toUpperCase() !== 'POST') return undefined
  if (init.body instanceof URLSearchParams) return init.body
  if (typeof init.body === 'string' && new Headers(init.headers).get('Content-Type')?.startsWith('application/x-www-form-urlencoded')) {
    return new URLSearchParams(init.body)
  }
  return undefined
}

/** The refresh token a request redeems, if it is a `refresh_token` grant. */
function refreshTokenRedeemedBy(init: RequestInit | undefined): string | undefined {
  const params = tokenRequestParams(init)
  return params?.get('grant_type') === 'refresh_token' ? (params.get('refresh_token') ?? undefined) : undefined
}

/** The same token request, redeeming the given refresh token instead. */
function withRefreshToken(init: RequestInit | undefined, refreshToken: string): RequestInit | undefined {
  const params = tokenRequestParams(init)
  if (!params || params.get('refresh_token') === refreshToken) return init
  const body = new URLSearchParams(params)
  body.set('refresh_token', refreshToken)
  return { ...init, body }
}

/** The same token request, without its `scope`. */
function withoutScope(init: RequestInit | undefined): RequestInit | undefined {
  const params = tokenRequestParams(init)
  if (!params?.has('scope')) return init
  const body = new URLSearchParams(params)
  body.delete('scope')
  return { ...init, body }
}

/**
 * Whether the authorization server refused a token request as malformed or for its scope: a 400
 * `invalid_request` (Salesforce) or `invalid_scope` (DataForSEO).
 */
async function refusedAsInvalidRequestOrScope(response: Response): Promise<boolean> {
  if (response.status !== 400) return false
  try {
    const body: unknown = await response.clone().json()
    const error = typeof body === 'object' && body !== null ? (body as { error?: unknown }).error : undefined
    return error === OAuthErrorCode.InvalidRequest || error === OAuthErrorCode.InvalidScope
  } catch {
    return false
  }
}

/**
 * Whether a token endpoint response is a 4xx OAuth refusal of a `refresh_token` grant that the
 * SDK's `auth()` would otherwise treat as fatal instead of falling back to a new sign-in.
 */
function isFatalRefreshRefusal(status: number, error: string): boolean {
  return status >= 400 && status < 500 && status !== 408 && status !== 429 && !PASS_THROUGH_REFRESH_ERRORS.has(error)
}

/**
 * Translates a 4xx OAuth refresh refusal the SDK would rethrow as fatal into `invalid_grant`,
 * preserving the server's original error code and description so the cause stays visible while the
 * SDK discards the refused token and falls back to a fresh authorization request (issue #396).
 */
function reauthResponseForRefusedRefresh(error: string, description: string | undefined, errorUri: string | undefined): Response {
  const detail = description && description !== error ? `${error}: ${description}` : error
  return new Response(
    JSON.stringify({
      error: OAuthErrorCode.InvalidGrant,
      error_description: detail,
      ...(errorUri ? { error_uri: errorUri } : {}),
    }),
    { status: 400, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } },
  )
}

/**
 * A token response carrying tokens that are already on disk, for a refresh another instance made.
 *
 * The SDK parses it like any other and saves what it holds, so it ends up with the token the store
 * already has. Only the expiry needs translating back, from the absolute time the store keeps to
 * the relative one a token response carries.
 */
function answerWithStoredTokens(stored: OAuthTokensWithExpiresAt): Response {
  const expiresIn = stored.expires_at === undefined ? stored.expires_in : Math.max(1, Math.floor((stored.expires_at - Date.now()) / 1000))
  const body = {
    access_token: stored.access_token,
    token_type: stored.token_type,
    refresh_token: stored.refresh_token,
    scope: stored.scope,
    id_token: stored.id_token,
    expires_in: expiresIn,
  }
  return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } })
}

/** What the transports ask of an auth provider that coordinates their token requests. */
export interface TokenRequestCoordinator {
  coordinateTokenRequests(fetchFn: FetchLike): FetchLike
}

/** What closing the remote transport tells an auth provider first. */
export interface ExitAware {
  prepareToExit(): void
}

/**
 * Whether the SDK should skip the RFC 8414 §3.3 issuer echo check when it discovers the
 * authorization server. The transports take this as their own option rather than reading it off
 * the provider, so `connectToRemoteServer` asks the provider for it when it builds them.
 */
export interface IssuerMetadataValidationPolicy {
  readonly skipIssuerMetadataValidation: boolean
}

/**
 * Implements the OAuthClientProvider interface for Node.js environments.
 * Handles OAuth flow and token storage for MCP clients.
 */
export class NodeOAuthClientProvider implements OAuthClientProvider, TokenRequestCoordinator, IssuerMetadataValidationPolicy, ExitAware {
  private serverUrlHash: string
  private callbackPath: string
  private clientName: string
  private clientUri: string
  private softwareId: string
  private softwareVersion: string
  private staticOAuthClientMetadata: StaticOAuthClientMetadata
  private staticOAuthClientInfo: StaticOAuthClientInformationFull
  /**
   * URL of a Client ID Metadata Document, which SEP-991 lets a server accept in place of a
   * registered client id. Read by the SDK, hence a public field rather than a private one.
   */
  clientMetadataUrl?: string
  private useIdToken: boolean
  private useDeviceCode: boolean
  private useClientCredentials: boolean
  /** So a server that never issues an ID token is reported once, not on every outgoing request. */
  private warnedAboutMissingIdToken = false
  private authorizeResource: string | undefined
  private authorizeParams: Record<string, string>
  private skipResourceParameter: boolean
  /** See {@link IssuerMetadataValidationPolicy}. Off unless `--skip-issuer-metadata-validation` is passed. */
  readonly skipIssuerMetadataValidation: boolean
  /** Set by `--authorization-server`; see {@link discoveryState} for how it reaches the SDK. */
  private authorizationServerOverride: string | undefined
  /**
   * Overrides how the SDK picks the RFC 8707 `resource` indicator. Only defined when we have
   * an opinion; otherwise the SDK derives it from Protected Resource Metadata as usual.
   */
  validateResourceURL?: (defaultResource: URL, discoveredResource?: string) => Promise<URL | undefined>
  private _state: string
  private _clientInfo: OAuthClientInformationFull | undefined
  private clientRegistrationSource: ClientRegistrationSource
  /** So {@link forgetSavedStaticClient} searches the store once, not on every read. */
  private checkedForSavedStaticClient = false
  private incomingState: string | undefined
  private authorizationServerMetadata: AuthorizationServerMetadata | undefined
  private protectedResourceMetadata: ProtectedResourceMetadata | undefined
  private wwwAuthenticateScope: string | undefined
  /** When tokens were last written, for spotting an exchange loop. See {@link TOKEN_STORM_LIMIT}. */
  private recentTokenWrites: number[] = []
  /** When sign-ins were last started, for spotting a loop that never gets as far as a token. */
  private recentAuthorizations: number[] = []
  /**
   * When automatic sign-ins were opened and not yet answered by a completed one, for the
   * keep-alive-paced loop {@link guardAgainstAuthorizationStorm} cannot see.
   * See {@link UNANSWERED_SIGN_IN_LIMIT}.
   */
  private unansweredSignIns: number[] = []
  /** In-flight proactive refresh, so concurrent requests share one refresh_token use */
  private refreshInFlight: Promise<OAuthTokensWithExpiresAt | undefined> | null = null
  /** Set once the process is about to exit. See {@link prepareToExit}. */
  private exiting = false
  /**
   * Refresh tokens the authorization server refused, and bearer credentials the MCP server answered
   * with 401: what "the refused token" means when this instance is asked to discard it, rather than
   * whatever the shared store happens to hold by then. See {@link discardRefusedTokens}.
   */
  private refusedRefreshTokens = new Set<string>()
  private rejectedBearers = new Set<string>()
  /** Concurrent requests share one client_credentials renewal, which has no refresh token. */
  private clientCredentialsInFlight: Promise<void> | null = null
  /**
   * The sign-in being started, so concurrent arms join it rather than race it.
   *
   * `challenge` is set by whichever arm saved its verifier first, and is what identifies that
   * arm's redirect among the several that follow. See {@link CONCURRENT_FLOW_WINDOW_MS}.
   */
  private pendingFlow: { state: string; startedAt: number; challenge?: string } | null = null
  /** The discovery the next redirect is built from, until {@link saveCodeVerifier} files it under its flow. */
  private flowDiscovery: OAuthDiscoveryState | undefined

  /**
   * Creates a new NodeOAuthClientProvider
   * @param options Configuration options for the provider
   */
  constructor(readonly options: OAuthProviderOptions) {
    this.serverUrlHash = options.serverUrlHash
    this.callbackPath = options.callbackPath || '/oauth/callback'
    this.clientName = options.clientName || 'MCP CLI Client'
    this.clientUri = options.clientUri || 'https://github.com/modelcontextprotocol/mcp-cli'
    this.softwareId = options.softwareId || '2e6dc280-f3c3-4e01-99a7-8181dbd1d23d'
    this.softwareVersion = options.softwareVersion || MCP_REMOTE_VERSION
    this.staticOAuthClientMetadata = options.staticOAuthClientMetadata
    this.staticOAuthClientInfo = options.staticOAuthClientInfo
    this.clientMetadataUrl = options.clientMetadataUrl
    this.useIdToken = options.useIdToken ?? false
    this.useDeviceCode = options.useDeviceCode ?? false
    this.useClientCredentials = options.useClientCredentials ?? false
    const trimmedAuthorizeResource = options.authorizeResource?.trim()
    this.authorizeResource = trimmedAuthorizeResource ? trimmedAuthorizeResource : undefined
    this.skipResourceParameter = options.skipResourceParameter ?? false
    this.skipIssuerMetadataValidation = options.skipIssuerMetadataValidation ?? false
    this.authorizationServerOverride = options.authorizationServer
    this.authorizeParams = options.authorizeParams ?? {}
    this._state = randomUUID()
    this._clientInfo = undefined
    this.clientRegistrationSource = undefined
    this.authorizationServerMetadata = options.authorizationServerMetadata
    this.protectedResourceMetadata = options.protectedResourceMetadata
    this.wwwAuthenticateScope = options.wwwAuthenticateScope

    // The SDK feeds one `resource` value into the authorization, token and refresh requests
    // (selectResourceURL -> startAuthorization / fetchToken / refreshAuthorization). Deciding
    // it here keeps those three in agreement, which RFC 8707 §2.2 requires - previously the
    // authorize URL was rewritten after the fact, so it could disagree with the token request.
    if (this.skipResourceParameter) {
      this.validateResourceURL = async () => {
        debugLog('Resource parameter disabled; omitting it from authorization and token requests')
        return undefined
      }
    } else if (this.authorizeResource) {
      const resourceUrl = new URL(this.authorizeResource)
      this.validateResourceURL = async () => resourceUrl
    } else if (this.hasExplicitTokenEndpoint) {
      // The SDK needs resource metadata to skip discovery, but our configured state is not a
      // server advertisement of RFC 8707 support. Preserve the no-metadata resource default.
      this.validateResourceURL = async () => undefined
    }
    // Otherwise left undefined so the SDK applies its default resource selection.
  }

  setCallbackPort(port: number): void {
    this.options.callbackPort = port
  }

  private get hasExplicitTokenEndpoint(): boolean {
    return this.useClientCredentials && !!this.options.tokenEndpoint
  }

  get redirectUrl(): string | undefined {
    // This selects the SDK's non-interactive token exchange, before it builds a PKCE redirect.
    if (this.hasExplicitTokenEndpoint) return undefined
    return buildRedirectUrl(this.options.host, this.options.callbackPort, this.callbackPath)
  }

  /**
   * The authorization-server discovery behind the current sign-in.
   *
   * For the authorization-code flow this is what {@link saveCodeVerifier} persisted for the flow
   * being redeemed, so the callback leg - possibly in whichever process ended up holding the
   * callback port - can check that the server which issued the code is the one it is redeemed
   * against (SEP-2352). With an explicit token endpoint there is no discovery and nothing to read
   * back: the state is synthesized from configuration.
   *
   * Scoped to a flow rather than kept as a cache. The SDK prefers a cached state over a live
   * challenge, so one that outlived its sign-in would pin a server that moved to another
   * authorization server to the old one - and nothing here would ever notice, since that server
   * never hands out a token to be refused. Outside a sign-in there is nothing to read, and the SDK
   * discovers afresh as it always has.
   */
  async discoveryState(): Promise<OAuthDiscoveryState | undefined> {
    if (this.hasExplicitTokenEndpoint) {
      const endpoint = new URL(this.options.tokenEndpoint!)
      return {
        authorizationServerUrl: endpoint.origin,
        authorizationServerMetadata: {
          issuer: endpoint.origin,
          token_endpoint: endpoint.href,
          grant_types_supported: ['client_credentials'],
          // The SDK types full OAuth/OIDC documents, but this grant has no authorization endpoint.
        } as unknown as OAuthDiscoveryState['authorizationServerMetadata'],
        // Both layers must be present: the SDK otherwise still probes protected-resource metadata
        // after a 401, even when the authorization server and token endpoint are already known.
        resourceMetadata: { resource: this.resourceServerUrl, authorization_servers: [endpoint.origin] },
      }
    }

    // Whatever the SDK goes on to use, so a redirect it builds from this is recorded under its flow
    this.flowDiscovery = await readJsonFile<OAuthDiscoveryState>(
      this.serverUrlHash,
      this.discoveryStateFile(this.flowState),
      DiscoveryStateSchema,
    )

    // `--authorization-server`: the SDK signs in at the authorization server a discovery state
    // names, rather than the first one the protected-resource metadata lists, so naming the chosen
    // one here is how it gets there. Only the URL is given. The SDK still fetches its metadata and
    // checks the issuer it publishes against that URL (RFC 8414 §3.3), and still reads the
    // protected-resource metadata for the resource indicator.
    //
    // A flow already under way for that server keeps the state it recorded. On the callback leg
    // (`incomingState`) nothing is made up: that state is what binds the code to the authorization
    // server that issued it (SEP-2352), and without it the SDK should refuse, as it otherwise would.
    if (
      this.authorizationServerOverride &&
      this.flowDiscovery?.authorizationServerUrl !== this.authorizationServerOverride &&
      this.incomingState === undefined
    ) {
      this.flowDiscovery = { authorizationServerUrl: this.authorizationServerOverride }
    }
    return this.flowDiscovery
  }

  /**
   * Holds the discovery the SDK just ran until {@link saveCodeVerifier} writes it.
   *
   * The SDK saves it before it asks for the flow's state, so there is no flow to file it under yet.
   * It needs the same durability as the code verifier - the redirect may complete in a different
   * process, which reads it back off disk - and is written alongside it.
   *
   * The explicit-token-endpoint flow performs no discovery, so the only state it could record is
   * the synthesized state above, which needs no persisting.
   */
  async saveDiscoveryState(state: OAuthDiscoveryState): Promise<void> {
    if (this.hasExplicitTokenEndpoint) return
    this.flowDiscovery = state
  }

  async prepareTokenRequest(scope?: string): Promise<URLSearchParams | undefined> {
    if (!this.hasExplicitTokenEndpoint) return undefined
    if (this.inTokenStorm()) throw this.tokenStormError()
    const clientInformation = await this.clientInformation()
    if (!clientInformation?.client_secret) {
      throw new Error('The client_credentials grant needs a client secret; supply it with --static-oauth-client-info')
    }
    const params = new URLSearchParams({ grant_type: 'client_credentials' })
    // Keep an operator-pinned scope authoritative even when a 401 challenges for another scope.
    const effectiveScope = this.staticOAuthClientMetadata?.scope?.trim() || scope
    if (effectiveScope) params.set('scope', effectiveScope)
    // saveTokens records this request so a renewal, including after restart, can repeat a scope
    // learned from the challenge even when the token response omits its optional scope field.
    this.wwwAuthenticateScope = effectiveScope
    log(`Requesting a token from ${new URL(this.options.tokenEndpoint!).origin} with the client_credentials grant`)
    return params
  }

  /**
   * The MCP server URL, for the RFC 8707 resource indicator. `options.serverUrl` holds the
   * authorization server URL by the time it reaches this class (see proxy.ts/client.ts), which
   * only coincides with the resource server when the two share an origin.
   */
  private get resourceServerUrl(): string {
    return this.options.resourceServerUrl ?? this.options.serverUrl
  }

  get clientMetadata() {
    const effectiveScope = this.getEffectiveScope()
    return {
      redirect_uris: this.redirectUrl ? [this.redirectUrl] : [],
      token_endpoint_auth_method: this.getTokenEndpointAuthMethod(),
      grant_types: this.grantTypes(),
      response_types: ['code'],
      client_name: this.clientName,
      client_uri: this.clientUri,
      software_id: this.softwareId,
      software_version: this.softwareVersion,
      ...this.staticOAuthClientMetadata,
      ...(effectiveScope ? { scope: effectiveScope } : {}),
    }
  }

  /**
   * The `state` this authorization will carry.
   *
   * Called once per flow, and the first provider method a new flow reaches, so it is where a
   * flow is recognised as new. Concurrent arms are handed the state of the flow already being
   * started: only one of them can be redeemed, and sharing the state means the code that comes
   * back names the verifier that flow actually saved.
   *
   * A new flow supersedes any code received for an earlier one, so the state a callback last
   * reported is dropped here - otherwise {@link flowState} would keep reading for a verifier this
   * flow never wrote (and {@link saveTokens} has since deleted).
   */
  state(): string {
    const pending = this.pendingFlow
    if (pending && Date.now() - pending.startedAt < CONCURRENT_FLOW_WINDOW_MS) {
      debugLog('Joining the sign-in already being started', { state: pending.state })
      return pending.state
    }

    this._state = randomUUID()
    this.incomingState = undefined
    this.pendingFlow = { state: this._state, startedAt: Date.now() }
    return this._state
  }

  /**
   * Gets the authorization server metadata, fetching it if not already available
   * @returns The authorization server metadata, or undefined if unavailable
   */
  async getAuthorizationServerMetadata(): Promise<AuthorizationServerMetadata | undefined> {
    // Already have metadata? Return it
    debugLog(`authorizationServerMetadata: ${JSON.stringify(this.authorizationServerMetadata)}`)
    if (this.authorizationServerMetadata) {
      return this.authorizationServerMetadata
    }

    // Fetch metadata and cache in memory for this session
    try {
      this.authorizationServerMetadata = await fetchAuthorizationServerMetadata(this.options.serverUrl)
      if (this.authorizationServerMetadata?.scopes_supported) {
        debugLog('Authorization server supports scopes', {
          scopes_supported: this.authorizationServerMetadata.scopes_supported,
        })
      }
      return this.authorizationServerMetadata
    } catch (error) {
      debugLog('Failed to fetch authorization server metadata', error)
      return undefined
    }
  }

  /**
   * Picks how this client will authenticate at the token endpoint, from what the server offers.
   *
   * `none` comes first because that is what this client honestly is: a public client on someone's
   * laptop, holding no secret worth the name and relying on PKCE. Registering as anything else,
   * only to be handed a secret that npx writes to disk, buys nothing.
   *
   * But an authorization server that leaves `none` out of `token_endpoint_auth_methods_supported`
   * has said it will not accept public clients, and registering as one anyway produced a client
   * whose token requests it then refused (see issue #184). So when `none` is not on offer we take
   * the best of the secret-based methods we can actually perform and let dynamic registration hand
   * us the secret; the SDK reads the method back off the registration and sends it that way.
   *
   * `private_key_jwt` and its relatives are left out deliberately - they need a key pair and a
   * signed assertion, neither of which this client has any way to produce.
   *
   * With no metadata to read we stay on `none`, which is what every server working today already
   * gets. RFC 8414's `client_secret_basic` default describes servers that publish metadata; one
   * that publishes none has told us nothing to act on.
   */
  private getTokenEndpointAuthMethod(): string {
    const supported = this.authorizationServerMetadata?.token_endpoint_auth_methods_supported
    if (!Array.isArray(supported) || supported.length === 0) {
      return 'none'
    }

    const method = TOKEN_ENDPOINT_AUTH_METHOD_PREFERENCE.find((candidate) => supported.includes(candidate))
    if (!method) {
      debugLog('Authorization server advertises no token endpoint auth method this client can perform', {
        token_endpoint_auth_methods_supported: supported,
      })
      return 'none'
    }

    if (method !== 'none') {
      debugLog('Registering with the token endpoint auth method the authorization server advertises', {
        token_endpoint_auth_method: method,
        token_endpoint_auth_methods_supported: supported,
      })
    }
    return method
  }

  private getEffectiveScope(): string {
    return this.requestedScope() ?? (this.hasExplicitTokenEndpoint ? '' : FALLBACK_SCOPE)
  }

  private requestedScope(): string | undefined {
    // Priority 1: User-provided scope from staticOAuthClientMetadata (highest priority)
    if (this.staticOAuthClientMetadata?.scope && this.staticOAuthClientMetadata.scope.trim().length > 0) {
      debugLog('Using scope from staticOAuthClientMetadata', { scope: this.staticOAuthClientMetadata.scope })
      return this.staticOAuthClientMetadata.scope
    }

    // Priority 2: Scope from WWW-Authenticate header (per MCP spec)
    if (this.wwwAuthenticateScope && this.wwwAuthenticateScope.trim().length > 0) {
      debugLog('Using scope from WWW-Authenticate header', { scope: this.wwwAuthenticateScope })
      return this.wwwAuthenticateScope
    }

    // Priority 3: Scopes from Protected Resource Metadata (RFC 9728)
    const resourceScopes = this.protectedResourceMetadata?.scopes_supported
    if (resourceScopes !== undefined) {
      if (resourceScopes.length === 0) {
        debugLog('Protected resource advertises no scopes (scopes_supported: []), omitting scope')
        return ''
      }
      const scope = resourceScopes.join(' ')
      debugLog('Using scopes from Protected Resource Metadata', {
        scopes_supported: resourceScopes,
        scope,
      })
      return scope
    }

    // Priority 4: Scope from client registration response
    if (this._clientInfo?.scope && this._clientInfo.scope.trim().length > 0) {
      debugLog('Using scope from client registration response', { scope: this._clientInfo.scope })
      return this._clientInfo.scope
    }

    // Priority 5: Use authorization server's supported scopes if advertised
    const authScopes = this.authorizationServerMetadata?.scopes_supported
    if (authScopes !== undefined) {
      if (authScopes.length === 0) {
        debugLog('Authorization server advertises no scopes (scopes_supported: []), omitting scope')
        return ''
      }
      const scope = authScopes.join(' ')
      debugLog('Using scopes from Authorization Server Metadata', {
        scopes_supported: authScopes,
        scope,
      })
      return scope
    }

    debugLog('No source describes the scope to request')
    return undefined
  }

  /**
   * Client authentication for every token request the SDK or this provider sends (the SDK's
   * `executeTokenRequest`). Once a provider supplies this hook the SDK skips its own client
   * authentication, so the hook reproduces that first, then adds the one parameter the SDK
   * leaves out: `scope` on a `refresh_token` grant.
   *
   * RFC 6749 section 6 makes `scope` optional on refresh and the SDK omits it. Microsoft Entra ID
   * reads a scopeless refresh from an app whose client id is also the resource as "requesting a
   * token for itself" and answers `AADSTS90009`, so the session dies at every access-token expiry
   * (modelcontextprotocol/typescript-sdk#2718, anthropics/claude-ai-mcp#840). Repeating the scope
   * the grant carries turns that 400 into a 200, and names nothing the original grant did not, so
   * most servers accept it too. Authorization-code exchanges are left exactly as they were.
   *
   * Not every server does: Salesforce answers a refresh that carries `scope` with `invalid_request`
   * (issue #396). Such a refusal is answered by {@link sendRefresh}, which sends the refresh again
   * without it and stops this hook from adding the scope from then on.
   *
   * An arrow property rather than a method: the SDK passes `provider.addClientAuthentication`
   * around unbound (see its `auth()`), so `this` has to travel with it.
   */
  addClientAuthentication: NonNullable<OAuthClientProvider['addClientAuthentication']> = async (headers, params, _url, metadata) => {
    const clientInformation = await this.clientInformation()
    if (clientInformation) {
      const authMethod = selectClientAuthMethod(
        this.hasExplicitTokenEndpoint && this.staticOAuthClientMetadata?.token_endpoint_auth_method
          ? { ...clientInformation, token_endpoint_auth_method: this.staticOAuthClientMetadata.token_endpoint_auth_method }
          : clientInformation,
        metadata?.token_endpoint_auth_methods_supported ?? [],
      )
      applyClientAuthentication(authMethod, clientInformation, headers, params)
    }
    if (params.get('grant_type') === 'refresh_token' && !params.has('scope') && !this.refreshScopeRefused) {
      const scope = await this.scopeToRepeatOnRefresh()
      // A server that advertises `scopes_supported: []` is asking for no scope at all, and `scope=`
      // is malformed rather than empty, so the parameter stays off the request entirely.
      if (scope) {
        params.set('scope', scope)
        debugLog('Added the requested scope to the refresh_token grant', { scope })
      }
    }
  }

  /** Set once the authorization server has refused a refresh for carrying `scope`. See {@link sendRefresh}. */
  private refreshScopeRefused = false

  /**
   * Sends a token request, and a refresh the server refused for its `scope` once more without it.
   *
   * The scope {@link addClientAuthentication} repeats is what Entra needs, but RFC 6749 section 6
   * makes it optional and some servers refuse it outright - Salesforce answers `invalid_request`,
   * "scope parameter not supported", and DataForSEO answers `invalid_scope` - which left the session
   * dead at every access-token expiry.
   * Salesforce rejects the scope before it checks the token, so sending the same grant again without
   * it spends nothing. Only once that second request succeeds do later refreshes stop adding the
   * scope; a refusal the retry does not cure (Entra's, say) leaves the behaviour as it was. The
   * retry's response is the one returned, so a dead refresh token still surfaces as `invalid_grant`.
   *
   * @param fetchFn The fetch to send the request with
   * @param url The token endpoint
   * @param init The request. Anything but a `refresh_token` grant that carries `scope` goes out untouched
   */
  private async sendRefresh(fetchFn: FetchLike, url: Parameters<FetchLike>[0], init: RequestInit | undefined): Promise<Response> {
    const response = await fetchFn(url, init)
    const params = tokenRequestParams(init)
    if (params?.get('grant_type') !== 'refresh_token' || !params.has('scope') || !(await refusedAsInvalidRequestOrScope(response)))
      return response

    debugLog('The authorization server refused the scope on the refresh_token grant; sending it again without')
    await response.body?.cancel()
    const retry = await fetchFn(url, withoutScope(init))
    if (retry.ok) this.refreshScopeRefused = true
    return retry
  }

  /**
   * The scope to repeat on a refresh: what the authorization server actually granted, when it said
   * so in the token response, and otherwise what this client asked for.
   *
   * RFC 6749 section 6 forbids a refresh from naming a scope the resource owner never granted, so
   * echoing the request back at a server that downscoped the authorization earns `invalid_scope`.
   * The grant is the safe thing to repeat, with one exception. Microsoft Entra ID echoes back a
   * `<resource>/.default` it added itself next to the resource-specific scopes that were asked for,
   * and then rejects that same string on refresh with `AADSTS70011` (".default scope can't be
   * combined with resource-specific scopes"), forcing an interactive sign-in at every access-token
   * expiry (github/copilot-cli#4464). Only that mix is narrowed, to the scopes that were both asked
   * for and granted, which keeps any downscoping the server applied.
   *
   * Any other grant is repeated as granted. Servers rename what they echo - Google answers `email`
   * with `https://www.googleapis.com/auth/userinfo.email` - and narrowing such a grant to the
   * entries that still match the request would refresh to a token missing the rest.
   */
  private async scopeToRepeatOnRefresh(): Promise<string> {
    const stored = await this.readStoredTokens()
    const requested = stored?.requested_scope ?? this.getEffectiveScope()
    const granted = stored?.scope
    if (granted === undefined) return requested
    const grantedScopes = splitScope(granted)
    if (!grantedScopes.some(isDefaultScope) || grantedScopes.every(isDefaultScope)) return granted
    // Scopes are case-sensitive (RFC 6749 section 3.3), but some servers normalise their case when
    // echoing them; matching loosely only decides which granted entries survive, as spelled granted.
    const asked = new Set(splitScope(requested).map((s) => s.toLowerCase()))
    const kept = grantedScopes.filter((s) => asked.has(s.toLowerCase()))
    if (kept.length === 0) return granted
    const scope = kept.join(' ')
    if (scope !== granted.trim()) {
      debugLog('Repeating only the granted scopes that were requested on refresh', { requested, granted, scope })
    }
    return scope
  }

  /**
   * Gets the client information if it exists
   * @param ctx The authorization server the SDK resolved, when it is the SDK asking
   * @returns The client information or undefined
   */
  async clientInformation(ctx?: OAuthClientInformationContext): Promise<StoredOAuthClientInformation | undefined> {
    debugLog('Reading client info')
    if (this.staticOAuthClientInfo) {
      debugLog('Returning static client info')
      this._clientInfo = this.staticOAuthClientInfo
      this.clientRegistrationSource = 'static'
      await this.forgetSavedStaticClient()
      // Vouched for by whoever configured it rather than by an authorization server, so it carries
      // whichever issuer the SDK resolved. Unstamped, the SDK warns on every sign-in (SEP-2352) and
      // hands it to saveClientInformation to stamp.
      return ctx ? { ...this.staticOAuthClientInfo, issuer: ctx.issuer } : this.staticOAuthClientInfo
    }

    const clientIdMetadataDocument = await this.clientIdMetadataDocument()
    if (clientIdMetadataDocument) {
      this.clientRegistrationSource = 'client-id-metadata-document'
      return clientIdMetadataDocument
    }

    const clientInfo = await readJsonFile<OAuthClientInformationFull & { issuer?: string }>(
      this.serverUrlHash,
      'client_info.json',
      ClientInformationStoreSchema,
    )

    if (clientInfo) {
      this._clientInfo = clientInfo
      if (this.clientRegistrationSource !== 'fresh-dynamic') {
        this.clientRegistrationSource = 'cached-dynamic'
      }
    }

    debugLog('Client info result:', clientInfo ? 'Found' : 'Not found')
    return clientInfo
  }

  /**
   * The client id to use when the authorization server accepts a Client ID Metadata Document.
   *
   * SEP-991 lets a client be identified by an HTTPS URL that serves its own metadata, removing the
   * need to register at all. That helps against servers with no dynamic registration, and against
   * those that hand out a fresh client on every run.
   *
   * The SDK has this branch too, but only reaches it when nothing is cached. Deciding it here
   * means a client that already registered dynamically switches over as soon as the flag is
   * passed, instead of quietly carrying on with the old registration.
   */
  private async clientIdMetadataDocument(): Promise<OAuthClientInformation | undefined> {
    if (!this.clientMetadataUrl) {
      return undefined
    }

    const metadata = await this.getAuthorizationServerMetadata()
    if (metadata?.client_id_metadata_document_supported !== true) {
      debugLog('Authorization server does not accept a client metadata document; registering instead', {
        clientMetadataUrl: this.clientMetadataUrl,
      })
      return undefined
    }

    debugLog('Identifying this client by its metadata document', { client_id: this.clientMetadataUrl })
    return { client_id: this.clientMetadataUrl }
  }

  /**
   * Removes the copy of the static client that versions before this one saved to client_info.json.
   *
   * They let the SDK's issuer stamp through to {@link saveClientInformation}, which wrote the static
   * client - secret and all - into the store. Only that copy goes: a registration of any other
   * client is what a run without the flag goes back to.
   */
  private async forgetSavedStaticClient(): Promise<void> {
    if (this.checkedForSavedStaticClient) return
    this.checkedForSavedStaticClient = true

    const saved = await readJsonFile<OAuthClientInformation>(
      this.serverUrlHash,
      'client_info.json',
      z.looseObject({ client_id: z.string() }),
    )
    if (saved && saved.client_id === this.staticOAuthClientInfo?.client_id) {
      debugLog('Removing the copy of the static client an earlier version saved')
      await deleteConfigFile(this.serverUrlHash, 'client_info.json')
    }
  }

  /**
   * Saves client information
   * @param clientInformation The client information to save
   */
  async saveClientInformation(clientInformation: OAuthClientInformationFull): Promise<void> {
    // A client id that is a metadata document URL is not a registration. It came from the command
    // line and is reproduced from there on every run, so caching it could only ever store the same
    // value or a stale one - and store it in a file this client cannot read back, since
    // client_info.json is parsed as a full registration and that shape has only a client_id. The
    // SDK offers it here because its own SEP-991 branch saves whatever it derives.
    if (this.clientMetadataUrl && clientInformation.client_id === this.clientMetadataUrl) {
      debugLog('Not caching a client id that came from a client metadata document')
      this.clientRegistrationSource = 'client-id-metadata-document'
      return
    }

    // Nor is a client pinned with --static-oauth-client-info, which is read from the command line
    // on every run as well. A copy would only put its secret in the store, for a run without the
    // flag to mistake for a registration of its own.
    if (this.staticOAuthClientInfo) {
      debugLog('Not caching the static client')
      return
    }

    // Saving the client we just read back is not a registration. The SDK re-saves a cached client
    // to stamp it with the issuer that vouched for it (SEP-2352), and treating that as a fresh
    // registration would retire the preflight in {@link preflightCachedDynamicClientRegistration} -
    // leaving a stale cached client to fail the sign-in it exists to recover from.
    const isRestampOfCachedClient =
      this.clientRegistrationSource === 'cached-dynamic' && clientInformation.client_id === this._clientInfo?.client_id

    debugLog('Saving client info', { client_id: clientInformation.client_id, restamp: isRestampOfCachedClient })
    this._clientInfo = clientInformation
    if (!isRestampOfCachedClient) {
      this.clientRegistrationSource = 'fresh-dynamic'
    }
    await writeJsonFile(this.serverUrlHash, 'client_info.json', clientInformation)
  }

  /**
   * Leaves the stored sign-in as it is from here on, because the process is about to exit.
   *
   * A server that rotates refresh tokens has spent one the moment it is presented. An exit that cuts
   * the exchange off loses what it was spent on, and the next start finds only the spent token: a
   * browser sign-in, or under reuse detection a revoked grant. So neither a refresh nor a sign-in is
   * started any more, while a refresh already under way is still waited for.
   */
  prepareToExit(): void {
    this.exiting = true
  }

  /**
   * Gets the OAuth tokens if they exist
   * @returns The OAuth tokens or undefined
   */
  async tokens(): Promise<OAuthTokens | undefined> {
    debugLog('Reading OAuth tokens')
    debugLog('Token request stack trace:', new Error().stack)

    const tokens = await readJsonFile<OAuthTokensWithExpiresAt>(this.serverUrlHash, 'tokens.json', OAuthTokensWithExpiresAtSchema)

    // A fresh process reads its tokens before the SDK asks for the client registration, but
    // `requestedScope()` prefers the scope that registration was given. Without it the comparison
    // below falls through to the authorization server's `scopes_supported`, which normally lists
    // scopes this client never asked for, so a valid token would be deleted on every start (#389).
    if (tokens && this._clientInfo === undefined) {
      await this.clientInformation()
    }

    if (tokens && this.scopeRequestChanged(tokens)) {
      log('The scopes this client asks for have changed since it signed in; signing in again')
      debugLog('Discarding a token obtained for a different scope request', {
        obtainedFor: tokens.requested_scope,
        nowRequesting: this.getEffectiveScope(),
      })
      // This token, not whatever a sibling may have saved in its place since it was read
      await deleteJsonFileIf(
        this.serverUrlHash,
        'tokens.json',
        OAuthTokensWithExpiresAtSchema,
        (stored) => stored === undefined || stored.access_token === tokens.access_token,
      )
      return undefined
    }

    if (tokens) {
      const timeLeft = tokens.expires_in || 0

      // Alert if expires_in is invalid
      if (typeof tokens.expires_in !== 'number' || tokens.expires_in < 0) {
        debugLog('⚠️ WARNING: Invalid expires_in detected while reading tokens ⚠️', {
          expiresIn: tokens.expires_in,
          tokenObject: JSON.stringify(tokens),
          stack: new Error('Invalid expires_in value').stack,
        })
      }

      // Use the persisted absolute expiry timestamp to detect imminent expiry,
      // refreshing ~60s early to avoid sending a token that is about to 401.
      const expiresAt = this.bearerExpiresAt(tokens)
      const isExpired = expiresAt ? Date.now() >= expiresAt - TOKEN_EXPIRY_MARGIN_MS : false

      debugLog('Token result:', {
        found: true,
        hasAccessToken: !!tokens.access_token,
        hasIdToken: !!tokens.id_token,
        hasRefreshToken: !!tokens.refresh_token,
        expiresIn: `${timeLeft} seconds`,
        expiresAt: expiresAt ? new Date(expiresAt).toISOString() : 'unknown',
        isExpired,
      })

      // Renew before the token is sent rather than after the server rejects it.
      // Waiting for a 401 assumes the server answers expiry with exactly 401 -
      // one that replies 400 or 403 instead never reaches the SDK's refresh path
      // and the connection just fails (see issue #273). Not on the way out: see `prepareToExit`.
      const mayRenew = !this.exiting || this.refreshInFlight !== null
      if (isExpired && mayRenew && this.hasExplicitTokenEndpoint) {
        try {
          await this.renewClientCredentials(tokens.requested_scope ?? tokens.scope)
          // Read the newly persisted token directly: a short-lived token may already fall inside
          // the expiry margin, and recursively calling tokens() would immediately renew it again.
          return this.asBearerTokens(
            await readJsonFile<OAuthTokensWithExpiresAt>(this.serverUrlHash, 'tokens.json', OAuthTokensWithExpiresAtSchema),
          )
        } catch (error) {
          // Renewal starts a minute before expiry, while the stored token is still accepted, so an
          // unreachable token endpoint must not fail a request that token could still carry. One that
          // has really expired is refused, and the SDK's 401 handling asks for a token again.
          debugLog('Proactive client_credentials renewal failed', error)
          log('Proactive token renewal failed, falling back to the stored token')
          return this.asBearerTokens(tokens)
        }
      }
      if (isExpired && mayRenew && tokens.refresh_token) {
        const refreshed = await this.refreshTokens(tokens.refresh_token)
        if (refreshed) {
          return this.asBearerTokens(refreshed)
        }
        // Refresh failed: hand back what we have and let the SDK's own 401
        // handling take it from here, exactly as it did before.
        log('Proactive token refresh failed, falling back to the stored token')
      }
    } else {
      debugLog('Token result: Not found')
    }

    return this.asBearerTokens(tokens)
  }

  private async renewClientCredentials(scope?: string): Promise<void> {
    if (!this.clientCredentialsInFlight) {
      // The SDK's non-interactive path does not call tokens(), so this cannot recurse. Use the same
      // configured endpoint, scope, resource, client authentication and fetch as its 401 retry.
      this.clientCredentialsInFlight = auth(this, {
        serverUrl: this.resourceServerUrl,
        scope,
        fetchFn: this.options.fetchFn,
        skipIssuerMetadataValidation: this.skipIssuerMetadataValidation,
      })
        .then(() => {})
        .finally(() => {
          this.clientCredentialsInFlight = null
        })
    }
    await this.clientCredentialsInFlight
  }

  /**
   * The token to present as the Bearer credential.
   *
   * An access token says what the caller may do; an ID token says who they are. A server that
   * verifies identity against an OIDC JWKS endpoint and reads claims like `sub` and `email` wants
   * the second and rejects the first outright - AWS Cognito in front of Bedrock AgentCore being
   * the deployment this was reported for (issue #219).
   *
   * Only the credential presented is swapped. The refresh token, and everything the SDK does with
   * it, is left alone, so renewal still happens the way the authorization server expects.
   */
  private asBearerTokens<T extends OAuthTokens>(tokens: T | undefined): T | undefined {
    if (!tokens || !this.useIdToken) {
      return tokens
    }

    if (!tokens.id_token) {
      // Sending the access token instead will almost certainly be refused - a server asked for an
      // ID token because it will not take the other one - but it fails once, with the server's own
      // message, rather than looping through a sign-in that returns the same tokens again.
      if (!this.warnedAboutMissingIdToken) {
        this.warnedAboutMissingIdToken = true
        log(
          'Warning: --use-id-token was passed but the authorization server issued no ID token, so the access token ' +
            'is being sent instead. An ID token is only returned when `openid` is among the requested scopes.',
        )
      }
      return tokens
    }

    debugLog('Presenting the ID token as the bearer credential')
    return { ...tokens, access_token: tokens.id_token }
  }

  /**
   * When the credential this client actually sends stops being accepted.
   *
   * `expires_in` describes the access token, which under `--use-id-token` is not what goes on the
   * wire. An ID token is issued alongside it with a lifetime of its own, so reading `exp` off the
   * JWT is what keeps the proactive refresh honest about the credential in use.
   */
  private bearerExpiresAt(tokens: OAuthTokensWithExpiresAt): number | undefined {
    if (!this.useIdToken || !tokens.id_token) {
      return tokens.expires_at
    }
    return jwtExpiresAt(tokens.id_token) ?? tokens.expires_at
  }

  /**
   * Whether this run is asking for something different from what the stored token was obtained for.
   *
   * Compares request against request, deliberately, not against what the server granted. An
   * authorization server may grant *less* than it was asked for (RFC 6749 3.3), and treating that
   * as a reason to sign in again is a loop with nothing to break it: the next sign-in returns the
   * same narrower grant, which is rejected the same way. Comparing the two requests only fires
   * when the configuration actually changed - a scope added to `--static-oauth-client-metadata`,
   * say - and then only once, because the new token records the new request.
   *
   * A token stored before this was recorded has no request to compare, and is left alone.
   *
   * @param tokens The tokens read from disk
   * @returns True if a fresh authorization is needed to cover what is being asked for now
   */
  private scopeRequestChanged(tokens: OAuthTokensWithExpiresAt): boolean {
    if (tokens.requested_scope === undefined) return false
    const requested = this.requestedScope()
    if (requested === undefined) return false
    return tokens.requested_scope !== requested
  }

  /**
   * Exchanges a refresh token for a new access token, reusing the same authorization
   * server, client credentials and RFC 8707 resource indicator the SDK would have
   * picked, so the refresh request agrees with the authorization that produced it.
   *
   * Concurrent callers share one attempt: `tokens()` runs on every outgoing request,
   * and with refresh token rotation a second, parallel use of the same token can
   * invalidate the whole chain rather than merely wasting a round trip.
   *
   * @param refreshToken The refresh token to redeem
   * @returns The refreshed tokens, or undefined if the refresh could not be completed
   */
  private async refreshTokens(refreshToken: string): Promise<OAuthTokensWithExpiresAt | undefined> {
    if (!this.refreshInFlight) {
      this.refreshInFlight = this.refreshOncePerHost(refreshToken).finally(() => {
        this.refreshInFlight = null
      })
    }
    return this.refreshInFlight
  }

  /**
   * Redeems the refresh token, or waits for whichever instance is already redeeming it.
   *
   * A host runs several instances against one server and they share a token store, so a refresh
   * token rotated by one of them is dead in the hands of the rest. {@link refreshInFlight} holds
   * this instance to a single use; nothing held the instances to a single use between them, and a
   * server that rotates without a grace period answers the second use by revoking the chain - a
   * browser sign-in in return for a burst of requests that were all legitimate.
   *
   * The callback port that arbitrates a sign-in is no help here. It is held only while a flow is
   * running, and a refresh happens without one, so there is no existing mutex to reuse and the
   * lease has to stand in for one. Losing the race is not fatal: the loser reads the token the
   * winner wrote, and failing that returns undefined into the path that existed before any of this.
   *
   * @param refreshToken The refresh token this instance set out to redeem
   * @returns The refreshed tokens, or undefined if the refresh could not be completed
   */
  private async refreshOncePerHost(refreshToken: string): Promise<OAuthTokensWithExpiresAt | undefined> {
    let lease = await this.takeRefreshLease()

    if (lease === undefined) {
      const sibling = await this.awaitRefreshBySibling()
      if (sibling.tokens) {
        debugLog('Another instance refreshed the token')
        return sibling.tokens
      }
      // A sibling that released its lease has already had its turn, and a second attempt at a
      // token it may have spent is the storm this exists to stop. Only work it never got to is
      // this instance's to pick up.
      if (!sibling.abandoned) return undefined

      lease = await this.takeRefreshLease()
      if (lease === undefined) return undefined
    }

    try {
      // A sibling may have rotated the token while this instance was reading it, or waiting for
      // the lease, so redeem whatever is on disk now rather than what the caller set out with.
      const stored = await readJsonFile<OAuthTokensWithExpiresAt>(this.serverUrlHash, 'tokens.json', OAuthTokensWithExpiresAtSchema)
      return await this.doRefreshTokens(stored?.refresh_token ?? refreshToken)
    } finally {
      if (lease !== UNCOORDINATED) await releaseConfigLease(this.serverUrlHash, REFRESH_LEASE_FILE, lease)
    }
  }

  /**
   * Takes the refresh lease.
   *
   * A store this instance cannot write is the refresh's own problem to report - it fails, says so,
   * and hands back undefined the way it always did. Failing here instead would turn that into an
   * exception out of `tokens()`, which is on the path of every outgoing request.
   *
   * @returns The lease, undefined if a sibling holds it, or {@link UNCOORDINATED} if no lease can be taken at all
   */
  private async takeRefreshLease(): Promise<string | undefined> {
    try {
      return await acquireConfigLease(this.serverUrlHash, REFRESH_LEASE_FILE, REFRESH_LEASE_MS)
    } catch (error) {
      debugLog('Could not take the refresh lease; refreshing without coordinating', error)
      return UNCOORDINATED
    }
  }

  /**
   * Waits on the instance holding the refresh lease, until it has something to show for it.
   *
   * Bounded by the lease rather than by a clock of its own: an owner that died is spotted within a
   * poll, and one that is alive but stuck runs out its {@link REFRESH_LEASE_MS} and is treated the
   * same. Reading the token before the lease matters, because the winner writes the token first
   * and only then lets go of the lease.
   *
   * @returns The token a sibling wrote, or whether it died still owing one
   */
  private async awaitRefreshBySibling(): Promise<{ tokens?: OAuthTokensWithExpiresAt; abandoned?: boolean }> {
    debugLog('Waiting for the instance already refreshing this token')

    for (;;) {
      await new Promise((resolve) => setTimeout(resolve, REFRESH_POLL_MS))

      const stored = await readJsonFile<OAuthTokensWithExpiresAt>(this.serverUrlHash, 'tokens.json', OAuthTokensWithExpiresAtSchema)
      if (stored?.expires_at !== undefined && Date.now() < stored.expires_at - TOKEN_EXPIRY_MARGIN_MS) return { tokens: stored }

      const holder = await readConfigLease(this.serverUrlHash, REFRESH_LEASE_FILE, REFRESH_LEASE_MS)
      if (!holder) return {}
      if (!holder.live) return { abandoned: true }
    }
  }

  private async doRefreshTokens(refreshToken: string): Promise<OAuthTokensWithExpiresAt | undefined> {
    try {
      const clientInformation = await this.clientInformation()
      if (!clientInformation) {
        debugLog('No client information available, cannot refresh proactively')
        return undefined
      }

      const metadata = await this.getAuthorizationServerMetadata()
      const authorizationServerUrl =
        this.authorizationServerOverride ??
        (this.protectedResourceMetadata ? getAuthorizationServerUrl(this.protectedResourceMetadata) : undefined) ??
        new URL('/', this.options.serverUrl).toString()
      const resource = await selectResourceURL(new URL(this.resourceServerUrl), this, this.protectedResourceMetadata)

      debugLog('Refreshing access token before it expires', { authorizationServerUrl, resource: resource?.toString() })

      // The SDK types metadata as the full OIDC discovery document, while ours is
      // the RFC 8414 subset. Only these two fields reach the token request
      // (executeTokenRequest), so narrow to them rather than cast the whole object.
      const tokenRequestMetadata = metadata
        ? ({
            token_endpoint: metadata.token_endpoint,
            token_endpoint_auth_methods_supported: metadata.token_endpoint_auth_methods_supported,
          } as Parameters<typeof refreshAuthorization>[1]['metadata'])
        : undefined

      const refreshed = await refreshAuthorization(authorizationServerUrl, {
        metadata: tokenRequestMetadata,
        clientInformation,
        refreshToken,
        resource,
        addClientAuthentication: this.addClientAuthentication,
        fetchFn: (url, init) => this.sendRefresh(fetch, url, init),
      })

      // Goes through saveTokens so the new expiry is persisted the same way
      await this.saveTokens(refreshed)
      log('Refreshed the access token before it expired')

      return OAuthTokensWithExpiresAtSchema.parse({
        ...refreshed,
        expires_at: refreshed.expires_in ? Date.now() + refreshed.expires_in * 1000 : undefined,
      })
    } catch (error) {
      if (error instanceof OAuthError && REFUSING_ERRORS.has(error.code)) this.rememberRefusal(this.refusedRefreshTokens, refreshToken)
      debugLog('Proactive token refresh failed', error)
      return undefined
    }
  }

  /**
   * Wraps the fetch the transports send with, so the SDK's own refresh is held to one use per host
   * as well.
   *
   * {@link tokens} renews a token about to expire under the refresh lease, but that is not the only
   * redemption. A token the MCP server refuses before it expires - revoked, say, or after a sleep
   * the clock did not notice - comes back as a 401, and the SDK's `auth()` answers that by redeeming
   * the refresh token itself, outside any lease. Instances that meet the 401 together each spend
   * the same refresh token. A server that rotates refuses all but the first with `invalid_grant`,
   * and the SDK answers that by discarding the stored token - by then, the fresh one the first
   * instance saved (issues #389, #380).
   *
   * The SDK sends that request through the transport's fetch, which is what this wraps. Anything
   * other than a `refresh_token` grant passes straight through, noting on the way any bearer
   * credential the MCP server answered with 401. See {@link discardRefusedTokens}.
   *
   * @param fetchFn The fetch to send requests with
   * @returns The same fetch, with refresh token redemptions coordinated across the host
   */
  coordinateTokenRequests(fetchFn: FetchLike): FetchLike {
    return async (url, init) => {
      const refreshToken = refreshTokenRedeemedBy(init)
      if (refreshToken !== undefined) {
        if (this.exiting) throw new Error('Not refreshing the token: mcp-remote is shutting down')
        return this.redeemForSdk(refreshToken, (sent) => this.sendRefresh(fetchFn, url, withRefreshToken(init, sent)))
      }

      const response = await fetchFn(url, init)
      if (response.status === 401) this.noteRejectedBearer(init)
      return response
    }
  }

  /**
   * Sends the SDK's refresh only while holding the refresh lease, and not at all once another
   * instance has redeemed the same refresh token.
   *
   * With the lease held the store is read again. A token there that already answers the refresh -
   * typically one a sibling saved after redeeming the same refresh token first - is the answer:
   * spending the old refresh token again earns `invalid_grant`, or under reuse detection (RFC 9700
   * §4.14.2) costs the whole grant. See {@link alreadyAnswers}. Otherwise the request goes out,
   * redeeming whatever refresh token is on disk now, and what it brings back is saved before the
   * lease is let go, so the next instance in line finds it rather than redeeming the same token.
   *
   * @param requested The refresh token the SDK set out to redeem
   * @param send Sends the request, redeeming the given refresh token
   * @returns The token endpoint's response, or one carrying the token already on disk
   */
  private async redeemForSdk(requested: string, send: (refreshToken: string) => Promise<Response>): Promise<Response> {
    const seen = (await this.readStoredTokens())?.access_token
    const deadline = Date.now() + REFRESH_LEASE_WAIT_MS

    let lease = await this.takeRefreshLease()
    while (lease === undefined) {
      const replacement = await this.awaitRedemptionBySibling(requested, seen)
      if (replacement) {
        debugLog('Another instance already redeemed this refresh token; answering with the token it saved')
        return answerWithStoredTokens(replacement)
      }
      lease = await this.takeRefreshLease()
      if (lease === undefined && Date.now() >= deadline) {
        debugLog('Could not take the refresh lease in time; refreshing without coordinating')
        lease = UNCOORDINATED
      }
    }

    try {
      const stored = await this.readStoredTokens()
      if (stored && this.alreadyAnswers(stored, requested, seen)) {
        debugLog('Another instance already redeemed this refresh token; answering with the token it saved')
        return answerWithStoredTokens(stored)
      }

      const redeemed = stored?.refresh_token ?? requested
      const response = await send(redeemed)
      return await this.recordRedemption(redeemed, response, stored)
    } finally {
      if (lease !== UNCOORDINATED) await releaseConfigLease(this.serverUrlHash, REFRESH_LEASE_FILE, lease)
    }
  }

  /**
   * Waits on the instance holding the refresh lease, until it saves a replacement for the token the
   * SDK set out to refresh or lets the lease go without one.
   *
   * @returns The replacement, or undefined once the lease is there to take - released, or abandoned by an owner that died or stalled
   */
  private async awaitRedemptionBySibling(requested: string, seen: string | undefined): Promise<OAuthTokensWithExpiresAt | undefined> {
    for (;;) {
      await new Promise((resolve) => setTimeout(resolve, REFRESH_POLL_MS))

      const stored = await this.readStoredTokens()
      if (stored && this.alreadyAnswers(stored, requested, seen)) return stored

      const holder = await readConfigLease(this.serverUrlHash, REFRESH_LEASE_FILE, REFRESH_LEASE_MS)
      if (!holder?.live) return undefined
    }
  }

  /**
   * Whether the stored token already answers the SDK's refresh, so redeeming would only rotate
   * again.
   *
   * It does when it replaced the token the SDK set out to refresh - another refresh token, or from
   * a server that does not rotate them, another access token than was on disk when the SDK asked.
   * It also does when the SDK is reacting to a 401 on an older token: the SDK refreshes whatever
   * `tokens()` hands it, and by the time it asks, that may already be the token a sibling, or this
   * instance's own proactive refresh, saved in its place. Rotating again then gains nothing, and a
   * server that revokes the previous access token on rotation would refuse every request already
   * carrying the new one.
   *
   * A token known to be refused, or already expired, answers nothing.
   *
   * @param stored What the store holds now
   * @param requested The refresh token the SDK set out to redeem
   * @param seen The access token on disk when it did
   */
  private alreadyAnswers(stored: OAuthTokensWithExpiresAt, requested: string, seen: string | undefined): boolean {
    const expiresAt = this.bearerExpiresAt(stored)
    if (expiresAt !== undefined && Date.now() >= expiresAt) return false
    if (this.wasRefused(stored)) return false
    if (stored.refresh_token !== requested || stored.access_token !== seen) return true
    return this.rejectedBearers.size > 0
  }

  /**
   * Saves what the token endpoint issued while the lease is still held, or notes the refresh token
   * it refused.
   *
   * The SDK saves the tokens too, but only once the response is back in its hands - after the lease
   * is gone, when the next instance in line would already have redeemed the old refresh token
   * again. A save that fails here is left to the SDK's: failing the response for it would turn a
   * refresh that worked into a sign-in.
   *
   * A 4xx OAuth refusal the SDK's `auth()` does not recover from (anything beyond `invalid_grant`,
   * `invalid_client`, `unauthorized_client`, `invalid_dpop_proof`, or `server_error`) is translated
   * to `invalid_grant` with the original error code and description intact, so the SDK discards the
   * refused token and falls back to a fresh authorization request instead of exiting fatally.
   */
  private async recordRedemption(redeemed: string, response: Response, stored: OAuthTokensWithExpiresAt | undefined): Promise<Response> {
    const body: unknown = await response
      .clone()
      .json()
      .catch(() => undefined)

    if (!response.ok) {
      const errorBody = typeof body === 'object' && body !== null ? (body as Record<string, unknown>) : undefined
      const error = typeof errorBody?.error === 'string' && errorBody.error.length > 0 ? errorBody.error : undefined
      if (error && REFUSING_ERRORS.has(error)) {
        this.rememberRefusal(this.refusedRefreshTokens, redeemed)
      } else if (error && isFatalRefreshRefusal(response.status, error)) {
        this.rememberRefusal(this.refusedRefreshTokens, redeemed)
        const description = typeof errorBody?.error_description === 'string' ? errorBody.error_description : undefined
        const errorUri = typeof errorBody?.error_uri === 'string' ? errorBody.error_uri : undefined
        const detail = description && description !== error ? `${error}: ${description}` : error
        log(`The authorization server refused the token refresh (${detail}); signing in again`)
        debugLog('Falling back to a new authorization request after a refused refresh', {
          status: response.status,
          error,
          error_description: description,
        })
        await response.body?.cancel()
        return reauthResponseForRefusedRefresh(error, description, errorUri)
      }
      return response
    }

    const issued = OAuthTokensSchema.safeParse(body)
    if (!issued.success) return response
    try {
      await writeJsonFile(
        this.serverUrlHash,
        'tokens.json',
        // A server that does not rotate leaves the refresh token out of its response
        this.storedForm({ ...issued.data, refresh_token: issued.data.refresh_token ?? redeemed, issuer: stored?.issuer }),
      )
    } catch (error) {
      debugLog('Could not save the refreshed token before releasing the lease', error)
    }
    return response
  }

  /** Notes the bearer credential a 401 answered, so that token counts as refused. */
  private noteRejectedBearer(init: RequestInit | undefined): void {
    const bearer = new Headers(init?.headers).get('Authorization')?.match(/^Bearer\s+(\S+)/i)?.[1]
    if (bearer) this.rememberRefusal(this.rejectedBearers, bearer)
  }

  private rememberRefusal(refusals: Set<string>, credential: string): void {
    refusals.add(credential)
    // A Set iterates in insertion order, so this drops the oldest
    for (const oldest of refusals) {
      if (refusals.size <= REFUSALS_REMEMBERED) break
      refusals.delete(oldest)
    }
  }

  /** Whether this instance has seen the token refused: its refresh token turned down, or its bearer answered with 401. */
  private wasRefused(tokens: OAuthTokensWithExpiresAt): boolean {
    return (
      (tokens.refresh_token !== undefined && this.refusedRefreshTokens.has(tokens.refresh_token)) ||
      this.rejectedBearers.has(tokens.access_token) ||
      (tokens.id_token !== undefined && this.rejectedBearers.has(tokens.id_token))
    )
  }

  /**
   * Deletes the stored token if it is one this instance has seen refused, and only then.
   *
   * A request to invalidate the tokens means the token that was refused: the SDK asks after a
   * refresh comes back `invalid_grant`, this package after the MCP server rejects a token it was
   * just issued. But the store is shared, and by the time the request arrives it may hold another
   * token - the one a sibling saved after redeeming the same refresh token first. Deleting by name
   * threw that away and sent every instance to the browser (issues #389, #380). A file that cannot
   * be read is no use to anyone, and goes either way.
   */
  private async discardRefusedTokens(): Promise<void> {
    const deleted = await deleteJsonFileIf(
      this.serverUrlHash,
      'tokens.json',
      OAuthTokensWithExpiresAtSchema,
      (stored) => stored === undefined || this.wasRefused(stored),
    )
    debugLog(deleted ? 'OAuth tokens invalidated' : 'Kept the stored token, which is not the one that was refused')
  }

  private readStoredTokens(): Promise<OAuthTokensWithExpiresAt | undefined> {
    return readJsonFile<OAuthTokensWithExpiresAt>(this.serverUrlHash, 'tokens.json', OAuthTokensWithExpiresAtSchema)
  }

  /** The tokens as they are kept on disk: with an absolute expiry, and the scope request they answer. */
  private storedForm(tokens: OAuthTokensWithExpiresAt): OAuthTokensWithExpiresAt {
    return {
      ...tokens,
      expires_at: tokens.expires_at ?? (tokens.expires_in ? Date.now() + tokens.expires_in * 1000 : undefined),
      requested_scope: this.getEffectiveScope(),
    }
  }

  /**
   * Saves OAuth tokens
   * @param tokens The tokens to save
   */
  /**
   * Stops this client taking part in a token exchange loop.
   *
   * An authorization server that keeps honouring a refresh token, for a resource server that keeps
   * rejecting the access tokens it returns, is a loop with nothing to end it: every rejection looks
   * to the SDK like a token worth refreshing. The SDK breaks that cycle for the request path, but
   * not for the standalone SSE stream, whose 401 handler re-enters authorization and reopens the
   * stream with no circuit breaker and no backoff - measured at several hundred exchanges a second,
   * indefinitely, which is what gets people rate-limited by their own identity provider.
   *
   * Every one of those exchanges ends here, so this is the one place the loop can be seen from and
   * the one place it can be stopped. Throwing fails the authorization that asked for the write,
   * which is what unwinds the stream's retry.
   *
   * The window is a sliding one, so a client that stops hammering is trusted again shortly after.
   */
  private inTokenStorm(): boolean {
    const now = Date.now()
    this.recentTokenWrites = this.recentTokenWrites.filter((at) => now - at < TOKEN_STORM_WINDOW_MS)
    return this.recentTokenWrites.length >= TOKEN_STORM_LIMIT
  }

  /** The error both halves of the brake raise, so the cause reads the same wherever it surfaces. */
  private tokenStormError(): Error {
    const seconds = TOKEN_STORM_WINDOW_MS / 1000
    log(
      `Stopping: ${TOKEN_STORM_LIMIT} access tokens were issued in the last ${seconds}s and the MCP server ` +
        `rejected them all. Asking for another would only repeat the exchange.`,
    )
    debugLog('Token exchange loop detected', { writes: this.recentTokenWrites.length, windowMs: TOKEN_STORM_WINDOW_MS })
    return new Error(
      `Stopped after ${TOKEN_STORM_LIMIT} token exchanges in ${seconds}s. The tokens being issued are not accepted ` +
        `by the MCP server - check that its audience and scopes match, or sign in again.`,
    )
  }

  private guardAgainstTokenStorm(): void {
    if (this.inTokenStorm()) throw this.tokenStormError()
    this.recentTokenWrites.push(Date.now())
  }

  /**
   * Stops a reconnect loop from opening a browser tab per turn.
   *
   * The token brake cannot see this one: a loop that fails before any token is issued leaves
   * {@link recentTokenWrites} empty, so the only thing that accumulates is tabs.
   */
  private guardAgainstAuthorizationStorm(): void {
    const now = Date.now()
    this.recentAuthorizations = this.recentAuthorizations.filter((at) => now - at < TOKEN_STORM_WINDOW_MS)

    if (this.recentAuthorizations.length >= AUTHORIZATION_STORM_LIMIT) {
      const seconds = TOKEN_STORM_WINDOW_MS / 1000
      log(`Stopping: ${AUTHORIZATION_STORM_LIMIT} sign-ins were started in the last ${seconds}s and none of them completed.`)
      debugLog('Authorization loop detected', { starts: this.recentAuthorizations.length, windowMs: TOKEN_STORM_WINDOW_MS })
      throw new Error(
        `Stopped after ${AUTHORIZATION_STORM_LIMIT} sign-ins in ${seconds}s, none of which completed. Opening another ` +
          `browser tab would only repeat it - check that the server accepts the tokens this client is being issued.`,
      )
    }

    this.recentAuthorizations.push(now)
  }

  /**
   * Whether this sign-in should open a browser tab, given the ones opened before it and unanswered.
   *
   * Tabs are counted rather than sign-ins because a tab is what the user is left with, and the count
   * only falls back to zero when one is answered by a sign-in that completes. A loop paced slower
   * than {@link TOKEN_STORM_WINDOW_MS} never trips {@link guardAgainstAuthorizationStorm}, so this is
   * what stops it from opening a tab per turn (issue #401).
   */
  private claimAutomaticSignIn(): boolean {
    const last = this.unansweredSignIns.at(-1)
    const now = Date.now()

    if (this.unansweredSignIns.length >= UNANSWERED_SIGN_IN_LIMIT) {
      log(
        `Not opening another sign-in tab: ${this.unansweredSignIns.length} automatic sign-ins have gone unanswered since ` +
          'the last completed one. Open the URL above in a browser to sign in.',
      )
      debugLog('Held back an automatic sign-in', { unanswered: this.unansweredSignIns.length })
      return false
    }

    if (last !== undefined && now - last < UNANSWERED_SIGN_IN_GAP_MS) {
      const seconds = Math.round((now - last) / 1000)
      log(
        `Not opening another sign-in tab yet: the last one was ${seconds}s ago and is still unanswered. Open the URL ` +
          'above in a browser to sign in.',
      )
      debugLog('Held back an automatic sign-in until the last tab has had a chance', {
        seconds,
        gapMs: UNANSWERED_SIGN_IN_GAP_MS,
      })
      return false
    }

    this.unansweredSignIns.push(now)
    return true
  }

  /**
   * Takes the stored shape rather than the SDK's `OAuthTokens`, because the SDK hands back
   * whatever {@link tokens} returned when it re-saves - `expires_at` and all. Naming that here
   * is what lets the expiry below be read instead of cast for.
   */
  async saveTokens(tokens: OAuthTokensWithExpiresAt): Promise<void> {
    this.guardAgainstTokenStorm()

    const timeLeft = tokens.expires_in || 0

    // Alert if expires_in is invalid
    if (typeof tokens.expires_in !== 'number' || tokens.expires_in < 0) {
      debugLog('⚠️ WARNING: Invalid expires_in detected in tokens ⚠️', {
        expiresIn: tokens.expires_in,
        tokenObject: JSON.stringify(tokens),
        stack: new Error('Invalid expires_in value').stack,
      })
    }

    debugLog('Saving tokens', {
      hasAccessToken: !!tokens.access_token,
      hasRefreshToken: !!tokens.refresh_token,
      expiresIn: `${timeLeft} seconds`,
      expiresInValue: tokens.expires_in,
    })

    // Persist an absolute expiry timestamp alongside the token so that future
    // reads can detect imminent expiry and refresh proactively (the spec only
    // provides the relative `expires_in`, which is meaningless once stored).
    //
    // A token that already carries `expires_at` was read back from disk - the SDK re-saves a
    // stored token to stamp the issuer on it - and its clock must not restart. Recomputing from
    // `expires_in` here declared a lapsed token good for another full lifetime, so on a 401 a
    // second instance judged it usable, skipped the shared sign-in and retried the dead
    // credential: one failed request and an extra browser tab per instance.
    await writeJsonFile(this.serverUrlHash, 'tokens.json', this.storedForm(tokens))

    // The flow is over, and its verifier and discovery are named after a state nothing will use again
    await deleteConfigFile(this.serverUrlHash, this.codeVerifierFile(this.flowState))
    await deleteConfigFile(this.serverUrlHash, this.discoveryStateFile(this.flowState))
    await deleteStaleConfigFiles(this.serverUrlHash, CODE_VERIFIER_PREFIX, ABANDONED_FLOW_AGE_MS)
    await deleteStaleConfigFiles(this.serverUrlHash, DISCOVERY_STATE_PREFIX, ABANDONED_FLOW_AGE_MS)

    // Closes the window early, so the next 401 opens a browser instead of joining a flow that has
    // already finished
    this.pendingFlow = null

    // The sign-in completed, so the tabs opened before it have been answered: a later lapse starts
    // with a fresh budget instead of carrying the last loop's. See {@link UNANSWERED_SIGN_IN_LIMIT}.
    this.unansweredSignIns = []
  }

  /**
   * Redirects the user to the authorization URL
   * @param authorizationUrl The URL to redirect to
   */
  async redirectToAuthorization(authorizationUrl: URL): Promise<void> {
    if (this.exiting) throw new Error('Not starting a sign-in: mcp-remote is shutting down')

    // A refused refresh sends the SDK down the full authorization path, so without this the brake
    // would turn an exchange loop into a browser-tab loop - the same storm, more visible.
    if (this.inTokenStorm()) throw this.tokenStormError()

    // Every concurrent arm arrives here with its own challenge, but only the one whose verifier
    // was kept can be redeemed. Sending the user to any of the others produces a code nothing can
    // exchange - and a browser tab per arm. The rest simply fail as ordinary 401s, and retry once
    // this flow has put tokens on disk.
    if (!this.ownsPendingFlow(authorizationUrl)) {
      log('A sign-in for this server is already under way; not starting another')
      debugLog('Suppressed a concurrent authorization redirect', { state: this.pendingFlow?.state })
      return
    }

    // The device grant needs no browser here and no URL to send one to, so the SDK's whole
    // redirect is replaced rather than followed. It returns once tokens are on disk, which is
    // what the reconnect above this then finds.
    if (this.useDeviceCode) {
      await this.authorizeWithDeviceCode()
      return
    }

    // Nobody is being asked for consent here, so there is no URL to send anyone to. Like the device
    // grant above, the whole redirect is replaced: this returns once tokens are on disk, which is
    // what the reconnect above this then finds.
    if (this.useClientCredentials) {
      await this.authorizeWithClientCredentials()
      return
    }

    // Optionally fetch metadata for debugging/informational purposes (non-blocking)
    this.getAuthorizationServerMetadata().catch(() => {
      // Ignore errors, metadata is optional
    })

    this.applyScope(authorizationUrl)
    this.applyAuthorizeParams(authorizationUrl)

    await this.preflightCachedDynamicClientRegistration(authorizationUrl)

    this.guardAgainstAuthorizationStorm()

    // Everything that can still refuse the redirect has been checked; from here the URL is handed
    // to a browser, and the code it comes back with is only worth anything if something is already
    // listening on the callback port named in it. The SDK calls this from inside its own 401
    // handler, i.e. before the code that owns the callback server has heard about the refused
    // request, so that server has to be started from here.
    if (this.options.ensureCallbackServer) {
      try {
        const { skipBrowserAuth } = await this.options.ensureCallbackServer()
        if (skipBrowserAuth) {
          log('Another instance is running the sign-in for this server; not opening another browser tab')
          return
        }
      } catch (error) {
        // Best effort: a callback server that cannot start must not turn the browser flow into a
        // different failure. The caller that would have owned it reports the reason when it handles
        // the 401 that sent us here.
        debugLog('Could not start the OAuth callback server before opening the browser', error)
      }
    }

    log(`\nPlease authorize this client by visiting:\n${authorizationUrl.toString()}\n`)

    debugLog('Redirecting to authorization URL', authorizationUrl.toString())

    // A tab per 401 is only a convenience on top of the URL above; once a few have gone unanswered,
    // a slower loop needs a brake of its own (see {@link UNANSWERED_SIGN_IN_LIMIT}), and the URL is
    // all that is left to offer.
    if (!this.claimAutomaticSignIn()) return

    if (await openBrowser(sanitizeUrl(authorizationUrl.toString()))) {
      log('Browser opened automatically.')
    } else {
      log('Could not open a browser automatically. Please copy and paste the URL above into your browser.')
    }
  }

  /**
   * Signs in with the device grant, and leaves the tokens where the next attempt will find them.
   *
   * Runs to completion here rather than handing anything back, because there is nothing to hand
   * back: no code arrives at a callback port, so the only trace of a finished sign-in is the
   * tokens on disk.
   */
  private async authorizeWithDeviceCode(): Promise<void> {
    const metadata = await this.getAuthorizationServerMetadata()
    if (!supportsDeviceAuthorization(metadata)) {
      throw new Error(
        '--device-code was passed but the authorization server does not offer the device grant. ' +
          'Remove the flag to sign in through a browser instead.',
      )
    }

    const clientInformation = await this.clientInformation()
    if (!clientInformation) {
      throw new Error('No OAuth client is registered, so there is nothing to authorize')
    }

    const scope = this.getEffectiveScope()
    const tokens = await authorizeWithDeviceCode({
      metadata: metadata!,
      clientInformation,
      scope: scope || undefined,
      resource: await this.deviceAuthorizationResource(),
    })

    await this.saveTokens(tokens)
  }

  /**
   * The RFC 8707 resource indicator to send with a device authorization, matching what the SDK
   * would put on an authorization code flow so the two cannot disagree about what the token is for.
   */
  /**
   * The grants to register for.
   *
   * `client_credentials` is listed alone: it has no user to come back as a refresh, and asking for
   * `authorization_code` alongside it would register a redirect-based client this flow never uses.
   */
  private grantTypes(): string[] {
    if (this.useClientCredentials) return ['client_credentials']
    if (this.useDeviceCode) return [DEVICE_CODE_GRANT_TYPE, 'refresh_token']
    return ['authorization_code', 'refresh_token']
  }

  /**
   * Signs in as the software itself, and leaves the token where the next attempt will find it.
   *
   * Runs to completion here for the same reason the device grant does: nothing arrives at a
   * callback port, so the only trace of a finished sign-in is the token on disk.
   */
  private async authorizeWithClientCredentials(): Promise<void> {
    const metadata = await this.getAuthorizationServerMetadata()
    if (!metadata) {
      throw new Error('Could not discover the authorization server metadata, so there is no token endpoint to ask')
    }

    const clientInformation = await this.clientInformation()
    if (!clientInformation) {
      throw new Error('No OAuth client credentials were supplied; pass them with --static-oauth-client-info')
    }

    // Not `getEffectiveScope`: its fallback is `openid email profile`, an OIDC *user* scope that
    // several authorization servers reject outright for a grant with no user in it. Asking for
    // nothing is the honest default here - the server knows what this client is entitled to.
    const scope = this.requestedScope()
    const tokens = await authorizeWithClientCredentials({
      metadata,
      clientInformation,
      scope: scope || undefined,
      resource: await this.deviceAuthorizationResource(),
    })

    await this.saveTokens(tokens)
  }

  private async deviceAuthorizationResource(): Promise<URL | undefined> {
    return selectResourceURL(new URL(this.resourceServerUrl), this, this.protectedResourceMetadata)
  }

  private async preflightCachedDynamicClientRegistration(authorizationUrl: URL): Promise<void> {
    if (this.clientRegistrationSource !== 'cached-dynamic') {
      return
    }

    let response: Response
    try {
      response = await fetch(authorizationUrl.toString(), {
        redirect: 'manual',
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(5_000),
      })
    } catch (error) {
      debugLog('Authorization preflight failed; continuing to browser authorization', error)
      return
    }

    if (response.status !== 400 && response.status !== 401) {
      return
    }

    let errorResponse: unknown
    try {
      errorResponse = await response.json()
    } catch (error) {
      debugLog('Authorization preflight returned invalid JSON; continuing to browser authorization', error)
      return
    }

    const registrationError = staleClientRegistrationError(errorResponse)
    if (!registrationError) {
      return
    }

    throw registrationError
  }

  /**
   * Decides which scope the authorization request asks for.
   *
   * The SDK has already put one on the URL, picked - in its order - from a scope it parsed out of a
   * live `WWW-Authenticate` challenge, the protected resource's `scopes_supported`, or the `scope`
   * in our own client metadata. The last two originate here, and this client's priority order for
   * them is not the SDK's, so they are replaced with what `getEffectiveScope` decided.
   *
   * A challenge scope does not originate here, and replacing it defeated the one thing it is for: a
   * 403 `insufficient_scope` names the scopes the call actually needed, the SDK re-runs
   * authorization asking for them, and overwriting them here re-requested exactly the scope that
   * had just been refused - so it was refused again and the SDK gave up with "Server returned 403
   * after trying upscoping" (see https://github.com/geelen/mcp-remote/issues/134).
   *
   * A scope the user pinned with `--static-oauth-client-metadata` still wins over both. They set it
   * because the scopes the server advertises do not work for them, and a challenge is the server
   * advertising them again.
   *
   * @param authorizationUrl The authorization URL to set the scope on, modified in place
   */
  /**
   * Adds the caller's own parameters to the authorization URL.
   *
   * Applied after everything this client decides for itself, so an explicitly requested value wins
   * - the flag exists precisely for servers whose requirements this client does not model. The
   * parameters the flow derives per request are refused at parse time instead.
   *
   * @param authorizationUrl The authorization URL to add parameters to, modified in place
   */
  private applyAuthorizeParams(authorizationUrl: URL): void {
    for (const [key, value] of Object.entries(this.authorizeParams)) {
      authorizationUrl.searchParams.set(key, value)
    }

    if (Object.keys(this.authorizeParams).length > 0) {
      debugLog('Added extra parameters to authorization URL', { keys: Object.keys(this.authorizeParams) })
    }
  }

  private applyScope(authorizationUrl: URL): void {
    const effectiveScope = this.getEffectiveScope()
    const requestedScope = authorizationUrl.searchParams.get('scope')
    const pinnedByUser = !!this.staticOAuthClientMetadata?.scope?.trim()
    const couldBeOurs = [effectiveScope, this.protectedResourceMetadata?.scopes_supported?.join(' ')]

    if (!pinnedByUser && requestedScope && !couldBeOurs.includes(requestedScope)) {
      log(`Authorizing with the scope the server asked for: ${requestedScope}`)
      debugLog('Keeping a scope this client did not supply', { scope: requestedScope, effectiveScope })
      return
    }

    if (effectiveScope) {
      authorizationUrl.searchParams.set('scope', effectiveScope)
      debugLog('Added scope parameter to authorization URL', { scopes: effectiveScope })
    } else {
      debugLog('Omitting scope parameter from authorization URL (no effective scope)')
    }
  }

  /**
   * Saves the PKCE code verifier
   *
   * The filename is scoped to this flow's authorization state rather than to the process, so a
   * code can still be redeemed by an instance that took the callback port over from the one that
   * started the flow. See https://github.com/geelen/mcp-remote/issues/235.
   *
   * Concurrent arms each generate their own PKCE pair, but only one challenge can be the one the
   * browser is sent to, and only the verifier matching it can be redeemed. The first to land wins
   * and later ones are dropped: overwriting meant the exchange presented one flow's verifier
   * against another's challenge, which every authorization server correctly rejects as
   * `invalid_grant` (see https://github.com/punkpeye/mcp-remote/issues/353).
   * @param codeVerifier The code verifier to save
   */
  async saveCodeVerifier(codeVerifier: string): Promise<void> {
    const flow = this.pendingFlow
    if (flow?.challenge !== undefined) {
      debugLog('Keeping the code verifier already saved for this sign-in', { state: flow.state })
      return
    }

    debugLog('Saving code verifier')
    const state = flow?.state ?? this._state
    await writeTextFile(this.serverUrlHash, this.codeVerifierFile(state), codeVerifier)
    // The callback leg checks the code against the authorization server this redirect was built
    // from (SEP-2352), in whichever instance holds the callback port by then
    if (this.flowDiscovery) {
      debugLog('Saving OAuth discovery state', { state })
      await writeJsonFile(this.serverUrlHash, this.discoveryStateFile(state), this.flowDiscovery)
    }
    if (flow) flow.challenge = codeChallengeFor(codeVerifier)
  }

  /**
   * Records the state a code came back with, so the flow that produced it decides which verifier
   * redeems it
   * @param state The state from the callback
   */
  useAuthorizationState(state: string): void {
    if (!ISSUED_STATE.test(state)) {
      log('Ignoring an authorization state this client could not have issued')
      debugLog('Rejected authorization state', { state })
      return
    }
    this.incomingState = state
  }

  /** The flow this instance is redeeming for: another instance's when a code names it. */
  private get flowState(): string {
    return this.incomingState ?? this._state
  }

  /**
   * Whether this redirect belongs to the flow whose verifier is the one on disk.
   *
   * The challenge in the authorization URL is the only thing tying a redirect back to the
   * verifier that produced it, since the SDK hands neither call a flow of its own to name.
   * Unrecognised flows are allowed through: suppressing a sign-in that turns out to be the only
   * one costs the user their connection, while an extra tab merely annoys.
   */
  private ownsPendingFlow(authorizationUrl: URL): boolean {
    const challenge = this.pendingFlow?.challenge
    if (challenge === undefined) return true
    return authorizationUrl.searchParams.get('code_challenge') === challenge
  }

  private codeVerifierFile(state: string): string {
    return `${CODE_VERIFIER_PREFIX}${state}.txt`
  }

  private discoveryStateFile(state: string): string {
    return `${DISCOVERY_STATE_PREFIX}${state}.json`
  }

  /**
   * Gets the PKCE code verifier
   * @returns The code verifier
   */
  async codeVerifier(): Promise<string> {
    debugLog('Reading code verifier')
    const verifier = await readTextFile(this.serverUrlHash, this.codeVerifierFile(this.flowState), 'No code verifier saved for session')
    debugLog('Code verifier found:', !!verifier)
    return verifier
  }

  /**
   * Invalidates the specified credentials
   * @param scope The scope of credentials to invalidate
   */
  async invalidateCredentials(scope: 'all' | 'client' | 'tokens' | 'verifier' | 'discovery'): Promise<void> {
    debugLog(`Invalidating credentials: ${scope}`)

    switch (scope) {
      case 'all':
        await Promise.all([
          deleteConfigFile(this.serverUrlHash, 'client_info.json'),
          deleteConfigFile(this.serverUrlHash, 'tokens.json'),
          deleteConfigFile(this.serverUrlHash, this.codeVerifierFile(this.flowState)),
          deleteConfigFile(this.serverUrlHash, this.discoveryStateFile(this.flowState)),
        ])
        this._clientInfo = undefined
        this.clientRegistrationSource = undefined
        this.pendingFlow = null
        this.flowDiscovery = undefined
        debugLog('All credentials invalidated')
        break

      case 'client':
        await deleteConfigFile(this.serverUrlHash, 'client_info.json')
        this._clientInfo = undefined
        this.clientRegistrationSource = undefined
        // A sign-in under way was started for the client being dropped, so no code it produces can
        // be redeemed. Left pending, it would suppress the redirect for the client registered next.
        // Its files are left for saveTokens to sweep: the SDK also drops a client the token endpoint
        // refuses and retries the exchange, which reads them - without them, a wrong client secret
        // is reported as the authorization server having changed.
        this.pendingFlow = null
        debugLog('Client information invalidated')
        break

      case 'tokens':
        await this.discardRefusedTokens()
        break

      case 'verifier':
        await deleteConfigFile(this.serverUrlHash, this.codeVerifierFile(this.flowState))
        await deleteConfigFile(this.serverUrlHash, this.discoveryStateFile(this.flowState))
        this.pendingFlow = null
        debugLog('Code verifier invalidated')
        break

      case 'discovery':
        await deleteConfigFile(this.serverUrlHash, this.discoveryStateFile(this.flowState))
        this.flowDiscovery = undefined
        debugLog('Discovery state invalidated')
        break

      default:
        throw new Error(`Unknown credential scope: ${scope}`)
    }
  }
}
