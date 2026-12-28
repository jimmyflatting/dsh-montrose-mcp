/**
 * OAuth 2.1 helpers for the Montrose MCP server: protected-resource and
 * authorization-server discovery, dynamic client registration, PKCE, code
 * exchange, and refresh-token grants.
 */

import { createHash, randomBytes } from 'node:crypto'

/** How long one discovery, registration, or token request may take. */
const REQUEST_TIMEOUT_MS = 20_000

/** Client name shown on Montrose's consent screen. */
const CLIENT_NAME = 'DeepSeek Harness'

/** An OAuth failure whose message is safe to show to the user. */
export class OAuthError extends Error {
  /**
   * @param message - user-facing reason.
   * @param options - standard Error options.
   */
  constructor(message, options) {
    super(message, options)
    this.name = 'OAuthError'
  }
}

/** The authorization server rejected a token request. */
export class TokenRequestError extends OAuthError {
  /**
   * @param message - user-facing reason.
   * @param options - the OAuth error code and HTTP status, when present.
   */
  constructor(message, { code, status } = {}) {
    super(message)
    this.name = 'TokenRequestError'
    this.code = code
    this.status = status
  }
}

/** No usable access token exists and the user must sign in again. */
export class AuthRequiredError extends OAuthError {
  /** @param message - user-facing reason. */
  constructor(message = 'Montrose sign-in is required') {
    super(message)
    this.name = 'AuthRequiredError'
  }
}

/**
 * Combine a caller's cancellation signal with a per-request timeout.
 * @param signal - the caller's lifetime signal, when it has one.
 * @returns a signal that aborts on either condition.
 */
function requestSignal(signal) {
  const timeout = AbortSignal.timeout(REQUEST_TIMEOUT_MS)
  return signal === undefined ? timeout : AbortSignal.any([signal, timeout])
}

/**
 * Read a JSON response without letting a non-JSON error page fail the read.
 * @param response - the Fetch response.
 * @returns the parsed body, or a bounded text field for a non-JSON body.
 */
async function readJson(response) {
  const text = await response.text()
  if (text === '') return {}
  try {
    return JSON.parse(text)
  } catch {
    return { __text: text.slice(0, 300) }
  }
}

/**
 * Render the server's OAuth error code and description without echoing a body.
 * @param body - parsed error response.
 * @param fallback - text to use when the body has no usable error fields.
 * @returns a short user-facing reason.
 */
function describeError(body, fallback) {
  if (body !== null && typeof body === 'object') {
    const code = typeof body.error === 'string' ? body.error : undefined
    const description = typeof body.error_description === 'string' ? body.error_description : undefined
    if (code !== undefined && description !== undefined) return `${code}: ${description.slice(0, 300)}`
    if (code !== undefined) return code
    if (typeof body.__text === 'string' && body.__text !== '') return fallback
  }
  return fallback
}

/**
 * Discover the protected resource and authorization-server metadata.
 * Montrose publishes both documents at the endpoint origin; its documented
 * endpoints are used as a fallback when a well-known document is unavailable.
 * @param mcpUrl - the MCP endpoint URL.
 * @param options - fetch implementation and cancellation.
 * @returns the resolved OAuth metadata.
 */
export async function discoverOAuth(mcpUrl, { fetchImpl = fetch, signal } = {}) {
  const endpoint = new URL(mcpUrl)
  const origin = endpoint.origin

  let protectedResource = {}
  try {
    const response = await fetchImpl(new URL('/.well-known/oauth-protected-resource', origin), {
      headers: { accept: 'application/json' },
      signal: requestSignal(signal),
    })
    if (response.ok) protectedResource = await readJson(response)
    else await response.body?.cancel().catch(() => {})
  } catch (error) {
    if (signal?.aborted) throw error
  }

  const authorizationServers = Array.isArray(protectedResource.authorization_servers)
    ? protectedResource.authorization_servers.filter(value => typeof value === 'string' && value !== '')
    : []
  const authorizationServer = authorizationServers[0] ?? origin

  let metadata = {}
  try {
    const response = await fetchImpl(new URL('/.well-known/oauth-authorization-server', authorizationServer), {
      headers: { accept: 'application/json' },
      signal: requestSignal(signal),
    })
    if (response.ok) metadata = await readJson(response)
    else await response.body?.cancel().catch(() => {})
  } catch (error) {
    if (signal?.aborted) throw error
  }

  const montroseFallback = endpoint.hostname === 'mcp.montrose.io'
  const authorizationEndpoint = typeof metadata.authorization_endpoint === 'string'
    ? metadata.authorization_endpoint
    : montroseFallback ? new URL('/authorize', origin).href : undefined
  const tokenEndpoint = typeof metadata.token_endpoint === 'string'
    ? metadata.token_endpoint
    : montroseFallback ? new URL('/token', origin).href : undefined
  const registrationEndpoint = typeof metadata.registration_endpoint === 'string'
    ? metadata.registration_endpoint
    : montroseFallback ? new URL('/register', origin).href : undefined

  if (authorizationEndpoint === undefined || tokenEndpoint === undefined) {
    throw new OAuthError('The Montrose MCP server did not publish OAuth endpoints.')
  }

  const scopes = Array.isArray(protectedResource.scopes_supported)
    ? protectedResource.scopes_supported
    : Array.isArray(metadata.scopes_supported) ? metadata.scopes_supported : []
  const scope = scopes.filter(value => typeof value === 'string' && value !== '').join(' ') || 'mcp'

  return {
    issuer: typeof metadata.issuer === 'string' ? metadata.issuer : authorizationServer,
    authorizationEndpoint,
    tokenEndpoint,
    registrationEndpoint,
    resource: typeof protectedResource.resource === 'string' ? protectedResource.resource : origin,
    scope,
    tokenEndpointAuthMethods: Array.isArray(metadata.token_endpoint_auth_methods_supported)
      ? metadata.token_endpoint_auth_methods_supported
      : [],
  }
}

/**
 * Create a PKCE verifier and its S256 challenge.
 * @returns the verifier and challenge.
 */
export function createPkcePair() {
  const codeVerifier = randomBytes(32).toString('base64url')
  const codeChallenge = createHash('sha256').update(codeVerifier).digest('base64url')
  return { codeVerifier, codeChallenge }
}

/**
 * Create a random OAuth state value.
 * @returns a URL-safe random string.
 */
export function createState() {
  return randomBytes(16).toString('base64url')
}

/**
 * Register this client dynamically at the authorization server.
 * Montrose requires no `client_uri` or `software_id`; sending the latter as a
 * software identifier makes its registration endpoint reject the request.
 * @param metadata - discovered authorization-server metadata.
 * @param redirectUri - the exact loopback callback URL.
 * @param options - fetch implementation and cancellation.
 * @returns the credentials needed for the authorization and token requests.
 */
export async function registerClient(metadata, redirectUri, { fetchImpl = fetch, signal } = {}) {
  if (metadata.registrationEndpoint === undefined) {
    throw new OAuthError('The Montrose MCP server does not support dynamic client registration.')
  }
  const authMethod = metadata.tokenEndpointAuthMethods.includes('client_secret_post')
    ? 'client_secret_post'
    : metadata.tokenEndpointAuthMethods.includes('none') ? 'none' : 'client_secret_post'

  const response = await fetchImpl(metadata.registrationEndpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({
      client_name: CLIENT_NAME,
      redirect_uris: [redirectUri],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: authMethod,
    }),
    signal: requestSignal(signal),
  })
  const body = await readJson(response)
  if (!response.ok) {
    if (response.status === 403 || response.status === 429) {
      throw new OAuthError(
        `Montrose blocked OAuth client registration (HTTP ${response.status}). Wait a few minutes, then run montrose_connection with action connect again; if it persists, check that MCP access is enabled at https://app.montrose.io/profil/mcp.`,
      )
    }
    throw new OAuthError(
      `Montrose rejected OAuth client registration (HTTP ${response.status}): ${describeError(body, 'no details')}`,
    )
  }
  if (typeof body.client_id !== 'string' || body.client_id === '') {
    throw new OAuthError('Montrose registered no OAuth client id.')
  }
  if (authMethod !== 'none' && (typeof body.client_secret !== 'string' || body.client_secret === '')) {
    throw new OAuthError('Montrose registered no OAuth client secret.')
  }
  return {
    clientId: body.client_id,
    clientSecret: typeof body.client_secret === 'string' ? body.client_secret : undefined,
    tokenEndpointAuthMethod: typeof body.token_endpoint_auth_method === 'string'
      ? body.token_endpoint_auth_method
      : authMethod,
  }
}

/**
 * Build the human-facing authorization URL.
 * @param metadata - discovered OAuth metadata.
 * @param input - client and PKCE values.
 * @returns the URL Montrose opens for BankID sign-in.
 */
export function buildAuthorizationUrl(metadata, input) {
  const url = new URL(metadata.authorizationEndpoint)
  url.searchParams.set('response_type', 'code')
  url.searchParams.set('client_id', input.clientId)
  url.searchParams.set('redirect_uri', input.redirectUri)
  url.searchParams.set('state', input.state)
  url.searchParams.set('code_challenge', input.codeChallenge)
  url.searchParams.set('code_challenge_method', 'S256')
  if (input.scope !== undefined && input.scope !== '') url.searchParams.set('scope', input.scope)
  if (input.resource !== undefined && input.resource !== '') url.searchParams.set('resource', input.resource)
  return url.href
}

/**
 * POST one token request, using the registered client's authentication method.
 * @param input - token endpoint, client, grant parameters, fetch options.
 * @returns the normalized token response.
 */
async function postToken({ tokenEndpoint, client, grant, fetchImpl = fetch, signal }) {
  const headers = { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' }
  const body = new URLSearchParams(grant)
  if (client.tokenEndpointAuthMethod === 'client_secret_basic') {
    headers.authorization = `Basic ${Buffer.from(`${client.clientId}:${client.clientSecret ?? ''}`).toString('base64')}`
  } else {
    body.set('client_id', client.clientId)
    if (client.tokenEndpointAuthMethod !== 'none') body.set('client_secret', client.clientSecret ?? '')
  }

  const response = await fetchImpl(tokenEndpoint, {
    method: 'POST',
    headers,
    body,
    signal: requestSignal(signal),
  })
  const data = await readJson(response)
  if (!response.ok) {
    throw new TokenRequestError(
      `Montrose token request failed (HTTP ${response.status}): ${describeError(data, 'no details')}`,
      { code: typeof data.error === 'string' ? data.error : undefined, status: response.status },
    )
  }
  if (typeof data.access_token !== 'string' || data.access_token === '') {
    throw new OAuthError('Montrose returned no access token.')
  }
  const expiresIn = Number(data.expires_in)
  return {
    accessToken: data.access_token,
    refreshToken: typeof data.refresh_token === 'string' && data.refresh_token !== '' ? data.refresh_token : undefined,
    expiresIn: Number.isFinite(expiresIn) && expiresIn > 0 ? expiresIn : 900,
    tokenType: typeof data.token_type === 'string' ? data.token_type : 'Bearer',
  }
}

/**
 * Exchange an authorization code for tokens.
 * @param input - metadata, client, redirect, code, and PKCE verifier.
 * @returns the token response.
 */
export function exchangeCode(input) {
  const grant = {
    grant_type: 'authorization_code',
    code: input.code,
    redirect_uri: input.redirectUri,
    code_verifier: input.codeVerifier,
  }
  if (input.resource !== undefined && input.resource !== '') grant.resource = input.resource
  return postToken({
    tokenEndpoint: input.metadata.tokenEndpoint,
    client: input.client,
    grant,
    fetchImpl: input.fetchImpl,
    signal: input.signal,
  })
}

/**
 * Refresh an access token.
 * @param input - metadata, client, refresh token, and resource.
 * @returns the token response.
 */
export function refreshAccessToken(input) {
  const grant = {
    grant_type: 'refresh_token',
    refresh_token: input.refreshToken,
  }
  if (input.resource !== undefined && input.resource !== '') grant.resource = input.resource
  return postToken({
    tokenEndpoint: input.metadata.tokenEndpoint,
    client: input.client,
    grant,
    fetchImpl: input.fetchImpl,
    signal: input.signal,
  })
}
