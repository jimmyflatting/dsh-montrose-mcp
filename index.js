/**
 * Montrose MCP connection for DeepSeek Harness.
 *
 * DSH's MCP client speaks Streamable HTTP but does not implement OAuth. This
 * plugin owns the OAuth grant, refreshes Montrose access tokens, and exposes a
 * loopback MCP forwarder that the shipped MCP manager can mount. The stored
 * grant lives in DSH's credential store, not in plugin configuration.
 */

import { spawn } from 'node:child_process'
import { createServer } from 'node:http'
import {
  AuthRequiredError,
  OAuthError,
  TokenRequestError,
  buildAuthorizationUrl,
  createPkcePair,
  createState,
  discoverOAuth,
  exchangeCode,
  refreshAccessToken,
  registerClient,
} from './oauth.js'
import { startBridgeServer } from './proxy.js'

/** Cordis plugin name; also the credential-record scope. */
export const name = 'montrose-mcp'

/** Services whose lifecycle must be active before this plugin runs. */
export const inject = ['tools', 'credentials', 'mcpManager']

const SERVER_NAME = 'montrose'
const TOOL_NAME = 'montrose_connection'
const RECORD_KEY = 'montrose-mcp/oauth'
const DEFAULT_MCP_URL = 'https://mcp.montrose.io/'
const DEFAULT_CALLBACK_PORT = 33418
const AUTH_TIMEOUT_MS = 30 * 60 * 1000
const ACCESS_TOKEN_MARGIN_MS = 30 * 1000
const AUTH_REJECT_CODES = new Set([
  'invalid_grant',
  'invalid_token',
  'invalid_client',
  'unauthorized_client',
  'access_denied',
])

/**
 * Build the model-facing connection tool definition.
 * @param execute - the runtime action handler.
 * @returns a registry-ready tool definition.
 */
function createConnectionTool(execute) {
  return {
    name: TOOL_NAME,
    description: [
      'Inspect or change the Montrose portfolio connection.',
      'Use status when Montrose portfolio tools are missing or the account needs sign-in.',
      'Use connect to start a BankID sign-in, reopen a waiting sign-in link, or restart a stopped connection when tokens already exist.',
      'Use disconnect to remove stored Montrose tokens from DSH.',
    ].join(' '),
    parameters: {
      type: 'object',
      properties: {
        action: {
          type: 'string',
          enum: ['status', 'connect', 'disconnect'],
          description: 'status (default) reports the connection; connect starts BankID sign-in; disconnect removes stored tokens.',
        },
      },
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          state: {
            type: 'string',
            enum: ['connected', 'connecting', 'signing-in', 'signed-out', 'error'],
          },
          message: { type: 'string' },
          authorizationUrl: { type: 'string' },
        },
        required: ['state', 'message'],
      },
      render(_args, value) {
        return [{ type: 'text', text: value.authorizationUrl ? `${value.message}\n${value.authorizationUrl}` : value.message }]
      },
    },
    execute,
  }
}

/**
 * Whether a value is a plain mapping.
 * @param value - candidate.
 * @returns true for non-array objects.
 */
function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

/**
 * Read the stored grant payload out of a credential record.
 * @param record - the stored credential record.
 * @returns the payload mapping, or an empty object.
 */
function payloadOf(record) {
  return record?.kind === 'grant' && isObject(record.payload) ? record.payload : {}
}

/**
 * Keep only the fields this plugin owns and drops malformed values. The
 * credentials seam stores the payload verbatim, so this also prevents a
 * hand-edited document from carrying unexpected shapes into the runtime.
 * @param raw - payload candidate.
 * @returns a clean payload mapping.
 */
function normalizePayload(raw) {
  const source = isObject(raw) ? raw : {}
  const payload = {}
  const stringFields = [
    'mcpUrl', 'redirectUri', 'clientId', 'clientSecret', 'tokenEndpointAuthMethod',
    'accessToken', 'refreshToken', 'tokenEndpoint', 'resource', 'scope', 'issuer',
  ]
  for (const field of stringFields) {
    if (typeof source[field] === 'string' && source[field] !== '') payload[field] = source[field]
  }
  if (typeof source.expiresAt === 'number' && Number.isFinite(source.expiresAt)) payload.expiresAt = source.expiresAt
  if (typeof source.prompted === 'boolean') payload.prompted = source.prompted
  if (typeof source.version === 'number' && Number.isFinite(source.version)) payload.version = source.version
  return payload
}

/**
 * Extract a bounded, display-safe error message.
 * @param error - caught value.
 * @returns one line of text.
 */
function errorMessage(error) {
  const message = error instanceof Error ? error.message : String(error)
  return message.replace(/\s+/g, ' ').slice(0, 500)
}

/**
 * Whether a token request failed because the grant is no longer usable.
 * @param error - a token-source error.
 * @returns true when the user must sign in again.
 */
function isAuthFailure(error) {
  if (error instanceof AuthRequiredError) return true
  if (error instanceof TokenRequestError) {
    return error.status === 401 || (error.code !== undefined && AUTH_REJECT_CODES.has(error.code))
  }
  return false
}

/**
 * Escape text placed into the standalone OAuth callback page.
 * @param value - untrusted server-supplied text.
 * @returns HTML-safe text.
 */
function escapeHtml(value) {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
}

/**
 * Compose the small standalone page shown after a browser callback. It uses
 * only inline styling and never includes a script.
 * @param status - HTTP status.
 * @param title - page heading.
 * @param message - explanatory text.
 * @returns HTML.
 */
function resultPage(status, title, message) {
  const color = status >= 400 ? '#9b2c2c' : '#1f6f43'
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>
  body { margin: 0; padding: 48px 24px; font-family: system-ui, -apple-system, "Segoe UI", sans-serif; background: #f6f7f9; color: #1c2530; }
  main { max-width: 520px; margin: 0 auto; padding: 28px 30px; background: #fff; border: 1px solid #d9dee6; border-radius: 12px; }
  h1 { margin: 0 0 10px; font-size: 20px; color: ${color}; }
  p { margin: 0; line-height: 1.5; color: #4a5665; }
</style>
</head>
<body>
<main>
<h1>${escapeHtml(title)}</h1>
<p>${escapeHtml(message)}</p>
</main>
</body>
</html>`
}

/**
 * Write the standalone callback page.
 * @param response - the local server response.
 * @param status - HTTP status.
 * @param title - page heading.
 * @param message - explanatory text.
 */
function sendPage(response, status, title, message) {
  if (response.headersSent) {
    response.destroy()
    return
  }
  response.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'",
  })
  response.end(resultPage(status, title, message))
}

/**
 * Close an HTTP server and any open connections.
 * @param server - the server to close.
 * @returns a promise that settles once it is closed.
 */
function closeServer(server) {
  return new Promise((resolve) => {
    server.close(() => resolve())
    server.closeAllConnections?.()
  })
}

/**
 * Build the runtime for one plugin instance.
 * @param ctx - the plugin context.
 * @param rawConfig - the Loader row configuration.
 * @returns the runtime.
 */
function createRuntime(ctx, rawConfig) {
  const config = isObject(rawConfig) ? rawConfig : {}
  const mcpUrl = new URL(typeof config.mcpUrl === 'string' && config.mcpUrl !== '' ? config.mcpUrl : DEFAULT_MCP_URL)
  if (mcpUrl.protocol !== 'https:' && mcpUrl.protocol !== 'http:') {
    throw new Error(`montrose-mcp: mcpUrl must be an http(s) URL, got ${mcpUrl.protocol}`)
  }
  if (mcpUrl.protocol === 'http:' && !['127.0.0.1', 'localhost', '[::1]'].includes(mcpUrl.hostname)) {
    throw new Error('montrose-mcp: mcpUrl must use https except on loopback addresses')
  }
  const configuredPort = Number.isInteger(config.callbackPort) ? config.callbackPort : undefined
  if (configuredPort !== undefined && (configuredPort < 1024 || configuredPort > 65535)) {
    throw new Error('montrose-mcp: callbackPort must be an integer from 1024 to 65535')
  }
  const autoOpenBrowser = config.autoOpenBrowser !== false

  const lifetime = new AbortController()
  let disposed = false
  let bridge = null
  let toolDispose = null
  let managerDispose = null
  let authServers = []
  let authServerPort
  let pendingAuth = null
  let authStartFlight = null
  let refreshFlight = null
  let lastError

  /**
   * Log without letting a logger failure affect the connection.
   * @param level - logger method name.
   * @param message - text to log.
   */
  function log(level, message) {
    try {
      ctx.logger?.[level]?.(message)
    } catch {
      // A logger failure must not interrupt a token or callback flow.
    }
  }

  /**
   * Read the normalized credential payload.
   * @returns the current payload.
   */
  async function loadPayload() {
    const record = await ctx.credentials.readRecord(RECORD_KEY)
    return normalizePayload(payloadOf(record))
  }

  /**
   * Serialized read-modify-write of this plugin's credential record.
   * @param mutator - receives the current payload; returns fields to merge, or undefined to leave it.
   * @returns the payload after the write.
   */
  async function mutatePayload(mutator) {
    let updated = null
    await ctx.credentials.modifyRecord(RECORD_KEY, async (current) => {
      const payload = normalizePayload(payloadOf(current))
      const next = await mutator(payload)
      if (next === undefined) {
        updated = payload
        return current
      }
      updated = normalizePayload({ ...payload, ...next })
      return { kind: 'grant', payload: updated }
    })
    return updated ?? normalizePayload(payloadOf(await ctx.credentials.readRecord(RECORD_KEY)))
  }

  /**
   * Whether the payload contains any token material.
   * @param payload - normalized payload.
   * @returns true for a stored access or refresh token.
   */
  function hasTokens(payload) {
    return (typeof payload.accessToken === 'string' && payload.accessToken !== '')
      || (typeof payload.refreshToken === 'string' && payload.refreshToken !== '')
  }

  /**
   * Whether the stored access token is usable for this endpoint.
   * @param payload - normalized payload.
   * @returns true before the refresh margin elapses.
   */
  function accessTokenIsFresh(payload) {
    return payload.mcpUrl === mcpUrl.href
      && typeof payload.accessToken === 'string'
      && typeof payload.expiresAt === 'number'
      && payload.expiresAt > Date.now() + ACCESS_TOKEN_MARGIN_MS
  }

  /**
   * Find this plugin's own MCP manager entry, when it is mounted. A
   * pre-existing configured server with the same name is not this connection.
   * @returns the live view, or undefined.
   */
  function managerView() {
    if (managerDispose === null) return undefined
    try {
      return ctx.mcpManager.list().find(view => view.name === SERVER_NAME)
    } catch {
      return undefined
    }
  }

  /**
   * Register the local forwarder with the MCP manager.
   * @returns a promise that settles after the registration call.
   */
  async function connectServer() {
    if (disposed) throw new Error('Montrose plugin is unloading')
    if (managerDispose !== null) return
    if (bridge === null) throw new Error('Montrose bridge is not running')
    try {
      managerDispose = ctx.mcpManager.register(SERVER_NAME, {
        transport: 'streamable-http',
        url: bridge.url,
        startupTimeoutMs: 30_000,
      })
    } catch (error) {
      lastError = `Could not register the Montrose MCP server: ${errorMessage(error)}`
      log('error', `montrose-mcp: ${lastError}`)
      throw error
    }
  }

  /**
   * Remove this plugin's registered MCP server, if any.
   */
  function unregisterServer() {
    if (managerDispose === null) return
    const dispose = managerDispose
    managerDispose = null
    try {
      dispose()
    } catch (error) {
      log('warn', `montrose-mcp: could not remove MCP registration: ${errorMessage(error)}`)
    }
  }

  /**
   * Begin a fresh authorization attempt, coalescing concurrent callers.
   * Automatic callers open a browser only when they create the attempt;
   * explicit callers may reopen an existing pending link.
   * @param options - whether to open a browser and whether this is explicit.
   * @returns the authorization URL.
   */
  async function beginAuth({ open = false, explicit = false } = {}) {
    if (disposed) throw new Error('Montrose plugin is unloading')
    if (pendingAuth !== null) {
      if (explicit) openBrowser(pendingAuth.url)
      return pendingAuth.url
    }
    if (authStartFlight !== null) {
      const url = await authStartFlight
      if (explicit) openBrowser(url)
      return url
    }
    authStartFlight = startAuth()
    try {
      const url = await authStartFlight
      if (open) openBrowser(url)
      return url
    } catch (error) {
      lastError = `Could not start Montrose sign-in: ${errorMessage(error)}`
      log('error', `montrose-mcp: ${lastError}`)
      throw error
    } finally {
      authStartFlight = null
    }
  }

  /**
   * Discover metadata, obtain or reuse a client registration, and publish a
   * pending authorization URL.
   * @returns the authorization URL.
   */
  async function startAuth() {
    assertAlive()
    lastError = undefined
    unregisterServer()
    const port = await ensureAuthServer()
    // Montrose's gateway rejects dynamic registration for 127.0.0.1
    // redirect URIs, while localhost is accepted. The callback listener is
    // bound to both loopback addresses so either host resolution reaches it.
    const redirectUri = `http://localhost:${port}/callback`
    const metadata = await discoverOAuth(mcpUrl.href, { signal: lifetime.signal })
    assertAlive()
    const current = await loadPayload()
    let client
    let replaceClient = false
    const clientHasCredentials = current.tokenEndpointAuthMethod === 'none'
      || typeof current.clientSecret === 'string'
    if (typeof current.clientId === 'string' && clientHasCredentials
      && current.redirectUri === redirectUri) {
      client = {
        clientId: current.clientId,
        clientSecret: current.clientSecret,
        tokenEndpointAuthMethod: current.tokenEndpointAuthMethod ?? 'client_secret_post',
      }
    } else {
      client = await registerClient(metadata, redirectUri, { signal: lifetime.signal })
      replaceClient = true
    }
    assertAlive()
    const { codeVerifier, codeChallenge } = createPkcePair()
    const state = createState()
    const url = buildAuthorizationUrl(metadata, {
      clientId: client.clientId,
      redirectUri,
      state,
      codeChallenge,
      resource: metadata.resource,
      scope: metadata.scope,
    })
    const clearTokens = replaceClient || current.mcpUrl !== mcpUrl.href
    await mutatePayload(payload => ({
      ...payload,
      version: 1,
      mcpUrl: mcpUrl.href,
      redirectUri,
      clientId: client.clientId,
      clientSecret: client.clientSecret,
      tokenEndpointAuthMethod: client.tokenEndpointAuthMethod,
      tokenEndpoint: metadata.tokenEndpoint,
      resource: metadata.resource,
      scope: metadata.scope,
      issuer: metadata.issuer,
      prompted: true,
      ...(clearTokens ? { accessToken: undefined, refreshToken: undefined, expiresAt: undefined } : {}),
    }))
    if (disposed) throw new Error('Montrose plugin is unloading')

    const timer = setTimeout(() => {
      if (pendingAuth?.state !== state) return
      pendingAuth = null
      lastError = 'The Montrose sign-in link expired. Use connect to start again.'
      log('warn', `montrose-mcp: ${lastError}`)
    }, AUTH_TIMEOUT_MS)
    timer.unref?.()
    pendingAuth = {
      url,
      state,
      codeVerifier,
      redirectUri,
      clientId: client.clientId,
      clientSecret: client.clientSecret,
      tokenEndpointAuthMethod: client.tokenEndpointAuthMethod,
      tokenEndpoint: metadata.tokenEndpoint,
      resource: metadata.resource,
      scope: metadata.scope,
      issuer: metadata.issuer,
      createdAt: Date.now(),
      timer,
    }
    return url
  }

  /**
   * Fail fast if the plugin is unloading.
   */
  function assertAlive() {
    if (disposed) throw new Error('Montrose plugin is unloading')
  }

  /**
   * Ensure the loopback callback listeners are running on both 127.0.0.1 and
   * ::1, so a browser resolving `localhost` to either address reaches them.
   * @returns the shared port.
   */
  async function ensureAuthServer() {
    if (authServers.length > 0) return authServerPort
    const current = await loadPayload()
    let savedPort
    if (typeof current.redirectUri === 'string') {
      try {
        savedPort = Number(new URL(current.redirectUri).port)
      } catch {
        savedPort = undefined
      }
    }
    const preferred = configuredPort ?? (Number.isInteger(savedPort) && savedPort > 0 ? savedPort : DEFAULT_CALLBACK_PORT)

    /**
     * Listen on one loopback address.
     * @param host - 127.0.0.1 or ::1.
     * @param port - TCP port, or 0 for any free port.
     * @returns the started server.
     */
    const listen = (host, port) => new Promise((resolve, reject) => {
      const server = createServer((request, response) => {
        void handleCallbackRequest(request, response).catch((error) => {
          log('error', `montrose-mcp: callback handler failed: ${errorMessage(error)}`)
          sendPage(response, 500, 'Montrose sign-in failed', 'The sign-in could not be completed. Return to DSH and try again.')
        })
      })
      const onError = (error) => {
        server.off('listening', onListening)
        reject(error)
      }
      const onListening = () => {
        server.off('error', onError)
        resolve(server)
      }
      server.once('error', onError)
      server.once('listening', onListening)
      server.listen(port, host)
    })

    /**
     * Bind both loopback families on one port.
     * @param port - preferred port, or 0 for any free port.
     * @returns the started servers and their port.
     */
    const listenLoopback = async (port) => {
      const servers = []
      try {
        const ipv4 = await listen('127.0.0.1', port)
        servers.push(ipv4)
        const address = ipv4.address()
        const actualPort = typeof address === 'object' && address !== null ? address.port : undefined
        if (actualPort === undefined) throw new Error('Montrose callback listener did not bind a port')
        try {
          servers.push(await listen('::1', actualPort))
        } catch (error) {
          const code = error?.code
          if (code !== 'EADDRNOTAVAIL' && code !== 'EAFNOSUPPORT' && code !== 'ENOTSUP' && code !== 'EPROTONOSUPPORT') {
            throw error
          }
          // IPv6 may be disabled on this host; the IPv4 listener still serves
          // `localhost` on systems that resolve it to 127.0.0.1.
        }
        return { servers, port: actualPort }
      } catch (error) {
        await Promise.all(servers.map(server => closeServer(server).catch(() => {})))
        throw error
      }
    }

    let bound
    try {
      bound = await listenLoopback(preferred)
    } catch (error) {
      if (error?.code === 'EADDRINUSE' && preferred !== 0) {
        bound = await listenLoopback(0)
      } else {
        throw error
      }
    }
    authServers = bound.servers
    authServerPort = bound.port
    return authServerPort
  }

  /**
   * Handle the browser's authorization callback.
   * @param request - the callback request.
   * @param response - the page response.
   */
  async function handleCallbackRequest(request, response) {
    let incoming
    try {
      incoming = new URL(request.url ?? '/', 'http://127.0.0.1')
    } catch {
      sendPage(response, 400, 'Invalid request', 'The sign-in response could not be read.')
      return
    }
    if (incoming.pathname !== '/callback') {
      sendPage(response, 404, 'Not found', 'This is the local Montrose sign-in callback.')
      return
    }
    const pending = pendingAuth
    if (pending === null) {
      sendPage(response, 400, 'No sign-in waiting', 'Start a new Montrose sign-in from DeepSeek Harness with montrose_connection action connect.')
      return
    }
    const state = incoming.searchParams.get('state') ?? ''
    if (state !== pending.state) {
      sendPage(response, 400, 'Sign-in rejected', 'The sign-in response did not match the pending request. Retrieve the current sign-in link with montrose_connection action connect in DeepSeek Harness.')
      return
    }
    const error = incoming.searchParams.get('error')
    if (error !== null) {
      const description = incoming.searchParams.get('error_description') ?? error
      clearPendingAuth()
      lastError = `Montrose sign-in was not completed: ${description}`
      log('warn', `montrose-mcp: ${lastError}`)
      sendPage(response, 400, 'Sign-in not completed', `${description} Run montrose_connection with action connect in DeepSeek Harness to start a new sign-in.`)
      return
    }
    const code = incoming.searchParams.get('code')
    if (code === null || code === '') {
      clearPendingAuth()
      lastError = 'Montrose sign-in returned no authorization code.'
      sendPage(response, 400, 'Sign-in rejected', 'Montrose returned no authorization code. Run montrose_connection with action connect in DeepSeek Harness to start a new sign-in.')
      return
    }
    const iss = incoming.searchParams.get('iss')
    if (iss !== null && pending.issuer !== undefined && iss !== pending.issuer) {
      clearPendingAuth()
      lastError = 'The sign-in issuer did not match the configured Montrose server.'
      sendPage(response, 400, 'Sign-in rejected', 'The sign-in issuer did not match the configured Montrose server. Run montrose_connection with action connect in DeepSeek Harness to start a new sign-in.')
      return
    }
    clearPendingAuth()
    try {
      const token = await exchangeCode({
        metadata: { tokenEndpoint: pending.tokenEndpoint },
        client: {
          clientId: pending.clientId,
          clientSecret: pending.clientSecret,
          tokenEndpointAuthMethod: pending.tokenEndpointAuthMethod,
        },
        redirectUri: pending.redirectUri,
        code,
        codeVerifier: pending.codeVerifier,
        resource: pending.resource,
        signal: lifetime.signal,
      })
      assertAlive()
      await mutatePayload(payload => ({
        ...payload,
        version: 1,
        mcpUrl: mcpUrl.href,
        accessToken: token.accessToken,
        refreshToken: token.refreshToken ?? payload.refreshToken,
        expiresAt: Date.now() + token.expiresIn * 1000,
        tokenEndpoint: pending.tokenEndpoint,
        resource: pending.resource,
        scope: pending.scope,
        issuer: pending.issuer,
        prompted: true,
      }))
      lastError = undefined
      log('info', 'montrose-mcp: Montrose sign-in completed')
      try {
        await connectServer()
        sendPage(response, 200, 'Montrose sign-in complete', 'Return to DeepSeek Harness. The portfolio tools appear after the MCP connection starts.')
      } catch {
        // connectServer records its own lastError; the sign-in itself succeeded.
        sendPage(response, 500, 'Signed in, but the MCP server did not start', 'The Montrose sign-in was saved. Return to DeepSeek Harness and check the montrose_connection status for the registration error.')
      }
    } catch (caught) {
      lastError = `Montrose sign-in failed: ${errorMessage(caught)}`
      log('error', `montrose-mcp: ${lastError}`)
      sendPage(response, 500, 'Sign-in failed', `${errorMessage(caught)} Run montrose_connection with action connect in DeepSeek Harness to try again.`)
    }
  }

  /**
   * Drop the pending authorization attempt and its timeout.
   */
  function clearPendingAuth() {
    if (pendingAuth?.timer !== undefined) clearTimeout(pendingAuth.timer)
    pendingAuth = null
  }

  /**
   * Obtain a usable access token, refreshing it inside the credential write
   * lock so two processes cannot lose a rotated refresh token.
   * @param force - refresh even when the access token is still fresh.
   * @returns the bearer token.
   */
  async function accessToken(force) {
    assertAlive()
    const payload = await loadPayload()
    if (!force && accessTokenIsFresh(payload)) return payload.accessToken
    if (refreshFlight !== null) return refreshFlight
    refreshFlight = refreshTokenFlow(force)
    try {
      return await refreshFlight
    } finally {
      refreshFlight = null
    }
  }

  /**
   * Perform one refresh-token grant.
   * @param force - requested by an upstream 401 rather than expiry.
   * @returns the new access token.
   */
  async function refreshTokenFlow(force) {
    let outcome
    await ctx.credentials.modifyRecord(RECORD_KEY, async (current) => {
      const payload = normalizePayload(payloadOf(current))
      if (payload.mcpUrl !== mcpUrl.href) {
        outcome = { kind: 'auth', message: 'The stored Montrose sign-in belongs to another endpoint.' }
        return current
      }
      if (!force && accessTokenIsFresh(payload)) {
        outcome = { kind: 'ok', token: payload.accessToken }
        return current
      }
      if (typeof payload.refreshToken !== 'string' || payload.refreshToken === ''
        || typeof payload.clientId !== 'string' || typeof payload.tokenEndpoint !== 'string') {
        outcome = { kind: 'auth', message: 'Montrose sign-in has expired.' }
        return {
          kind: 'grant',
          payload: normalizePayload({
            ...payload,
            accessToken: undefined,
            refreshToken: undefined,
            expiresAt: undefined,
          }),
        }
      }
      let token
      try {
        token = await refreshAccessToken({
          metadata: { tokenEndpoint: payload.tokenEndpoint },
          client: {
            clientId: payload.clientId,
            clientSecret: payload.clientSecret,
            tokenEndpointAuthMethod: payload.tokenEndpointAuthMethod ?? 'client_secret_post',
          },
          refreshToken: payload.refreshToken,
          resource: payload.resource,
          signal: lifetime.signal,
        })
      } catch (error) {
        if (isAuthFailure(error)) {
          const clearClient = error instanceof TokenRequestError && error.code === 'invalid_client'
          outcome = { kind: 'auth', message: errorMessage(error) }
          return {
            kind: 'grant',
            payload: normalizePayload({
              ...payload,
              ...(clearClient
                ? { clientId: undefined, clientSecret: undefined, tokenEndpointAuthMethod: undefined }
                : {}),
              accessToken: undefined,
              refreshToken: undefined,
              expiresAt: undefined,
            }),
          }
        }
        outcome = { kind: 'error', message: errorMessage(error) }
        return current
      }
      outcome = { kind: 'ok', token: token.accessToken }
      return {
        kind: 'grant',
        payload: normalizePayload({
          ...payload,
          accessToken: token.accessToken,
          refreshToken: token.refreshToken ?? payload.refreshToken,
          expiresAt: Date.now() + token.expiresIn * 1000,
        }),
      }
    })
    if (outcome?.kind === 'ok') return outcome.token
    if (outcome?.kind === 'auth') {
      // The proxy reports this one auth failure to handleAuthRequired. Do not
      // start a second sign-in here or the user gets two browser windows.
      throw new AuthRequiredError(outcome.message)
    }
    throw new OAuthError(outcome?.message ?? 'Could not refresh the Montrose access token.')
  }

  /**
   * React to a rejection that requires a new sign-in.
   * @param error - the auth failure.
   */
  function handleAuthRequired(error) {
    if (disposed) return
    lastError = errorMessage(error)
    log('warn', `montrose-mcp: ${lastError}; starting a new sign-in`)
    unregisterServer()
    void beginAuth({ open: autoOpenBrowser }).catch((caught) => {
      lastError = `Could not start Montrose sign-in: ${errorMessage(caught)}`
      log('error', `montrose-mcp: ${lastError}`)
    })
  }

  /**
   * Open the authorization URL in the system browser.
   * @param url - the Montrose sign-in URL.
   */
  function openBrowser(url) {
    if (disposed) return
    const command = process.platform === 'darwin'
      ? 'open'
      : process.platform === 'win32' ? 'cmd' : (process.env.BROWSER || 'xdg-open')
    const args = process.platform === 'win32' ? ['/c', 'start', '', url] : [url]
    try {
      const child = spawn(command, args, { detached: true, stdio: 'ignore' })
      child.on('error', (error) => {
        log('warn', `montrose-mcp: could not open a browser (${errorMessage(error)}). Open the sign-in link from montrose_connection instead.`)
      })
      child.unref()
    } catch (error) {
      log('warn', `montrose-mcp: could not open a browser (${errorMessage(error)}). Open the sign-in link from montrose_connection instead.`)
    }
  }

  /**
   * Build the status result from the connection's live state.
   * @returns the tool result.
   */
  async function statusResult() {
    if (pendingAuth !== null) {
      return {
        state: 'signing-in',
        message: 'Montrose sign-in is waiting. Complete the BankID login in your browser; if no window opened, open the link below.',
        authorizationUrl: pendingAuth.url,
      }
    }
    const view = managerView()
    if (view !== undefined) {
      const status = view.status
      if (status.state === 'connected') {
        if (status.toolCount === 0) {
          return {
            state: 'connected',
            message: 'Montrose MCP is connected but exposes no tools. Check that MCP access is enabled in Montrose Profile settings.',
          }
        }
        return { state: 'connected', message: `Montrose MCP is connected with ${status.toolCount} portfolio tools.` }
      }
      if (status.state === 'connecting') {
        return { state: 'connecting', message: 'Montrose MCP is connecting. Ask again in a moment.' }
      }
      if (status.state === 'reconnecting') {
        const detail = status.lastError === undefined ? '' : `: ${status.lastError}`
        return { state: 'connecting', message: `Montrose MCP is reconnecting${detail}. Ask again in a moment, or use connect if it does not recover.` }
      }
      if (status.state === 'failed') {
        return { state: 'error', message: `Montrose MCP stopped: ${status.lastError ?? status.reason}. Use connect to restart it.` }
      }
      if (status.state === 'waiting-credentials') {
        return { state: 'error', message: `Montrose MCP is waiting for credentials: ${status.lastError}. Use connect to retry.` }
      }
      if (status.state === 'closed') {
        return { state: 'error', message: 'Montrose MCP is closed. Use connect to restart it.' }
      }
      if (status.state === 'disabled') {
        return { state: 'signed-out', message: 'Montrose MCP is disabled.' }
      }
    }
    if (lastError !== undefined) return { state: 'error', message: lastError }
    const payload = await loadPayload()
    if (hasTokens(payload)) {
      return { state: 'error', message: 'Montrose is signed in, but its MCP server is not registered. Use connect to start it.' }
    }
    return { state: 'signed-out', message: 'Montrose is not connected. Use connect to sign in with BankID.' }
  }

  /**
   * Start or repair the connection.
   * @returns the tool result.
   */
  async function connect() {
    if (disposed) return { state: 'error', message: 'The Montrose plugin is unloading.' }
    if (pendingAuth !== null) {
      try {
        const url = await beginAuth({ open: true, explicit: true })
        return {
          state: 'signing-in',
          message: 'Montrose sign-in is waiting. Complete the BankID login in your browser; if no window opened, open the link below.',
          authorizationUrl: url,
        }
      } catch (error) {
        return { state: 'error', message: errorMessage(error) }
      }
    }
    const existing = managerView()
    if (existing?.status.state === 'connected') return statusResult()

    const payload = await loadPayload()
    if (!hasTokens(payload) || payload.mcpUrl !== mcpUrl.href) {
      try {
        const url = await beginAuth({ open: true, explicit: true })
        return {
          state: 'signing-in',
          message: 'Open the Montrose sign-in link and finish BankID login. The portfolio tools appear after sign-in.',
          authorizationUrl: url,
        }
      } catch (error) {
        return { state: 'error', message: errorMessage(error) }
      }
    }

    if (existing !== undefined) {
      const state = existing.status.state
      if (state !== 'failed' && state !== 'waiting-credentials' && state !== 'closed') {
        return statusResult()
      }
      try {
        await ctx.mcpManager.restart(SERVER_NAME)
        return { state: 'connecting', message: 'Montrose MCP is restarting. Ask again in a moment.' }
      } catch (error) {
        lastError = `Could not restart the Montrose MCP server: ${errorMessage(error)}`
        return { state: 'error', message: lastError }
      }
    }

    try {
      await connectServer()
      return { state: 'connecting', message: 'Montrose MCP is starting. Ask again in a moment.' }
    } catch (error) {
      return { state: 'error', message: `Could not start the Montrose MCP server: ${errorMessage(error)}` }
    }
  }

  /**
   * Remove stored tokens and the live connection.
   * @returns the tool result.
   */
  async function disconnect() {
    clearPendingAuth()
    unregisterServer()
    try {
      await mutatePayload(payload => ({
        ...payload,
        accessToken: undefined,
        refreshToken: undefined,
        expiresAt: undefined,
        prompted: true,
      }))
    } catch (error) {
      return { state: 'error', message: `Could not remove the stored Montrose tokens: ${errorMessage(error)}` }
    }
    lastError = undefined
    return {
      state: 'signed-out',
      message: 'Montrose was disconnected. Stored tokens were removed; the local OAuth client registration is kept for a faster next sign-in. This does not revoke access in Montrose; turn MCP access off in Montrose Profile settings to revoke it.',
    }
  }

  /**
   * Execute the model-facing tool action.
   * @param args - tool arguments.
   * @returns the tool result.
   */
  async function connectionAction(args) {
    const action = isObject(args) && typeof args.action === 'string' ? args.action : 'status'
    if (action === 'status') return statusResult()
    if (action === 'connect') return connect()
    if (action === 'disconnect') return disconnect()
    return { state: 'error', message: `Unknown Montrose action "${action}". Use status, connect, or disconnect.` }
  }

  /**
   * Start the plugin: register the status tool, start the forwarder, and use
   * stored tokens or begin the first sign-in.
   */
  async function start() {
    toolDispose = ctx.tools.register(createConnectionTool(connectionAction))
    bridge = await startBridgeServer({
      targetUrl: mcpUrl.href,
      getAccessToken: ({ force }) => accessToken(force),
      onAuthRequired: (error) => handleAuthRequired(error),
      isAuthError: isAuthFailure,
    })
    const payload = await loadPayload()
    if (hasTokens(payload) && payload.mcpUrl === mcpUrl.href) {
      try {
        await connectServer()
      } catch {
        // connectServer recorded the failure; the status tool reports it.
      }
    } else if (!payload.prompted) {
      void beginAuth({ open: autoOpenBrowser }).catch((error) => {
        lastError = `Could not start Montrose sign-in: ${errorMessage(error)}`
        log('error', `montrose-mcp: ${lastError}`)
      })
    }
  }

  /**
   * Release all plugin-owned resources.
   */
  async function dispose() {
    if (disposed) return
    disposed = true
    lifetime.abort()
    clearPendingAuth()
    unregisterServer()
    if (toolDispose !== null) {
      const disposeTool = toolDispose
      toolDispose = null
      try {
        disposeTool()
      } catch {
        // Registration cleanup is idempotent and may already have run.
      }
    }
    const auth = authServers
    authServers = []
    authServerPort = undefined
    for (const server of auth) await closeServer(server).catch(() => {})
    const forwarder = bridge
    bridge = null
    if (forwarder !== null) await forwarder.close().catch(() => {})
  }

  return { start, dispose, connectionAction }
}

/**
 * Activate the plugin.
 * @param ctx - the plugin context.
 * @param config - the Loader row configuration.
 */
export async function apply(ctx, config = {}) {
  const runtime = createRuntime(ctx, config)
  ctx.effect(() => () => runtime.dispose(), 'montrose-mcp')
  try {
    await runtime.start()
  } catch (error) {
    await runtime.dispose().catch(() => {})
    throw error
  }
}
