/**
 * End-to-end exercise of the plugin runtime against a local mock of
 * Montrose's OAuth and MCP endpoints. No network or browser is used.
 */

import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { apply } from '../index.js'
import { registerClient } from '../oauth.js'

/** Requests with short test deadlines. */
const fetchWithTimeout = (url, init = {}) => fetch(url, { ...init, signal: AbortSignal.timeout(10_000) })

/** Read a request body. */
async function bodyOf(request) {
  const chunks = []
  for await (const chunk of request) chunks.push(chunk)
  return Buffer.concat(chunks).toString('utf8')
}

/** Read URL-encoded or JSON body. */
function parseBody(text, contentType) {
  if (contentType?.includes('application/json')) return JSON.parse(text)
  return Object.fromEntries(new URLSearchParams(text))
}

/** Start one mock OAuth + MCP server. */
async function startMock() {
  const clients = new Map()
  const codes = new Map()
  const refreshTokens = new Map()
  const validAccessTokens = new Set()
  const registerBodies = []
  const state = {
    registerCount: 0,
    refreshCount: 0,
    revoked: [],
    lastAuthorization: null,
    failRefresh: false,
  }
  let tokenCounter = 0
  let baseUrl

  const server = createServer(async (request, response) => {
    const incoming = new URL(request.url ?? '/', baseUrl)
    const send = (status, headers, body) => {
      response.writeHead(status, headers)
      response.end(body)
    }
    try {
      if (request.method === 'GET' && incoming.pathname === '/.well-known/oauth-protected-resource') {
        send(200, { 'content-type': 'application/json' }, JSON.stringify({
          resource: baseUrl,
          authorization_servers: [baseUrl],
          scopes_supported: ['mcp'],
          bearer_methods_supported: ['header'],
        }))
        return
      }
      if (request.method === 'GET' && incoming.pathname === '/.well-known/oauth-authorization-server') {
        send(200, { 'content-type': 'application/json' }, JSON.stringify({
          issuer: baseUrl,
          authorization_endpoint: `${baseUrl}/authorize`,
          token_endpoint: `${baseUrl}/token`,
          registration_endpoint: `${baseUrl}/register`,
          response_types_supported: ['code'],
          grant_types_supported: ['authorization_code', 'refresh_token'],
          token_endpoint_auth_methods_supported: ['client_secret_post'],
          code_challenge_methods_supported: ['S256'],
          scopes_supported: ['mcp'],
        }))
        return
      }
      if (request.method === 'POST' && incoming.pathname === '/register') {
        const body = parseBody(await bodyOf(request), request.headers['content-type'])
        registerBodies.push(body)
        assert.equal(body.software_id, undefined, 'registration must not send software_id to Montrose')
        assert.equal(body.redirect_uris.length, 1)
        const clientId = `client-${clients.size + 1}`
        const client = {
          clientId,
          clientSecret: `secret-${clients.size + 1}`,
          redirectUri: body.redirect_uris[0],
        }
        clients.set(clientId, client)
        state.registerCount += 1
        send(200, { 'content-type': 'application/json' }, JSON.stringify({
          client_id: clientId,
          client_secret: client.clientSecret,
          token_endpoint_auth_method: 'client_secret_post',
          redirect_uris: [client.redirectUri],
          require_proof_key: true,
        }))
        return
      }
      if (request.method === 'GET' && incoming.pathname === '/authorize') {
        const params = incoming.searchParams
        state.lastAuthorization = Object.fromEntries(params)
        const client = clients.get(params.get('client_id'))
        if (params.get('response_type') !== 'code' || client === undefined
          || params.get('redirect_uri') !== client.redirectUri
          || params.get('code_challenge') === null
          || params.get('code_challenge_method') !== 'S256'
          || params.get('scope') !== 'mcp'
          || params.get('resource') !== baseUrl) {
          send(400, { 'content-type': 'text/plain' }, 'invalid authorization request')
          return
        }
        const code = `code-${randomBytes(8).toString('hex')}`
        codes.set(code, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          codeChallenge: params.get('code_challenge'),
        })
        const location = new URL(client.redirectUri)
        location.searchParams.set('code', code)
        location.searchParams.set('state', params.get('state') ?? '')
        location.searchParams.set('iss', baseUrl)
        response.writeHead(302, { location: location.href })
        response.end()
        return
      }
      if (request.method === 'POST' && incoming.pathname === '/token') {
        const body = parseBody(await bodyOf(request), request.headers['content-type'])
        const client = clients.get(body.client_id)
        if (client === undefined || client.clientSecret !== body.client_secret) {
          send(401, { 'content-type': 'application/json' }, JSON.stringify({ error: 'invalid_client' }))
          return
        }
        let subject
        if (body.grant_type === 'authorization_code') {
          const code = codes.get(body.code)
          if (code === undefined || code.clientId !== client.clientId || code.redirectUri !== body.redirect_uri) {
            send(400, { 'content-type': 'application/json' }, JSON.stringify({ error: 'invalid_grant' }))
            return
          }
          const challenge = createHash('sha256').update(body.code_verifier ?? '').digest('base64url')
          if (challenge !== code.codeChallenge) {
            send(400, { 'content-type': 'application/json' }, JSON.stringify({ error: 'invalid_grant' }))
            return
          }
          codes.delete(body.code)
          subject = body.code
        } else if (body.grant_type === 'refresh_token') {
          if (state.failRefresh) {
            send(400, { 'content-type': 'application/json' }, JSON.stringify({ error: 'invalid_grant' }))
            return
          }
          const recorded = refreshTokens.get(body.refresh_token)
          if (recorded === undefined || recorded !== client.clientId) {
            send(400, { 'content-type': 'application/json' }, JSON.stringify({ error: 'invalid_grant' }))
            return
          }
          refreshTokens.delete(body.refresh_token)
          subject = body.refresh_token
          state.refreshCount += 1
        } else {
          send(400, { 'content-type': 'application/json' }, JSON.stringify({ error: 'unsupported_grant_type' }))
          return
        }
        tokenCounter += 1
        const accessToken = `access-${tokenCounter}`
        const refreshToken = `refresh-${tokenCounter}`
        validAccessTokens.add(accessToken)
        refreshTokens.set(refreshToken, client.clientId)
        send(200, { 'content-type': 'application/json' }, JSON.stringify({
          access_token: accessToken,
          refresh_token: refreshToken,
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'mcp',
          subject,
        }))
        return
      }
      if (incoming.pathname === '/mcp') {
        const auth = request.headers.authorization
        const token = typeof auth === 'string' && auth.startsWith('Bearer ') ? auth.slice('Bearer '.length) : undefined
        if (token === undefined || !validAccessTokens.has(token)) {
          send(401, { 'content-type': 'application/json' }, JSON.stringify({ error: 'invalid_token' }))
          return
        }
        const rpc = JSON.parse(await bodyOf(request))
        if (rpc.method === 'initialize') {
          send(200, {
            'content-type': 'application/json',
            'mcp-session-id': 'test-session',
          }, JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              protocolVersion: rpc.params?.protocolVersion ?? '2025-06-18',
              capabilities: { tools: {} },
              serverInfo: { name: 'mock-montrose', version: '0.0.0' },
            },
          }))
          return
        }
        if (rpc.method === 'tools/list') {
          send(200, { 'content-type': 'application/json' }, JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              tools: [{
                name: 'get_user_accounts',
                description: 'List accounts.',
                inputSchema: { type: 'object', properties: {} },
              }],
            },
          }))
          return
        }
        if (rpc.method === 'tools/call') {
          send(200, { 'content-type': 'application/json' }, JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: { content: [{ type: 'text', text: 'ok' }] },
          }))
          return
        }
        send(200, { 'content-type': 'application/json' }, JSON.stringify({
          jsonrpc: '2.0',
          id: rpc.id,
          error: { code: -32601, message: 'method not found' },
        }))
        return
      }
      send(404, { 'content-type': 'text/plain' }, 'not found')
    } catch (error) {
      send(500, { 'content-type': 'text/plain' }, error instanceof Error ? error.message : String(error))
    }
  })

  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  const address = server.address()
  baseUrl = `http://127.0.0.1:${address.port}`
  return {
    baseUrl,
    state,
    registerBodies,
    validAccessTokens,
    clients,
    async close() {
      await new Promise((resolve) => {
        server.close(resolve)
        server.closeAllConnections?.()
      })
    },
  }
}

/** A fake credentials service with serialized modifications. */
function createFakeCredentials() {
  let record
  let tail = Promise.resolve()
  const enqueue = (operation) => {
    const next = tail.then(operation, operation)
    tail = next.catch(() => {})
    return next
  }
  return {
    async readRecord() {
      await tail
      return record
    },
    modifyRecord(_key, mutate) {
      return enqueue(async () => {
        const next = await mutate(record)
        if (next !== undefined) record = next
        return record
      })
    },
    async deleteRecord() {
      await tail
      record = undefined
    },
    async describeRecord() {
      return { configured: record !== undefined, writable: true }
    },
    async listRecords() {
      return []
    },
  }
}

/** A fake MCP manager that records registrations. */
function createFakeManager() {
  const registrations = new Map()
  return {
    registrations,
    register(name, entry) {
      registrations.set(name, entry)
      return () => registrations.delete(name)
    },
    list() {
      return [...registrations].map(([name]) => ({
        name,
        configured: false,
        status: { state: 'connecting', attempt: 0 },
      }))
    },
    async restart(name) {
      if (!registrations.has(name)) throw new Error(`no registered server ${name}`)
    },
  }
}

/** Wait for a predicate with a bounded deadline. */
async function waitFor(probe, { timeoutMs = 8000, intervalMs = 50, label = 'condition' } = {}) {
  const deadline = Date.now() + timeoutMs
  let last
  while (Date.now() < deadline) {
    last = await probe()
    if (last) return last
    await new Promise(resolve => setTimeout(resolve, intervalMs))
  }
  throw new Error(`timed out waiting for ${label}; last value: ${JSON.stringify(last)}`)
}

/** Find one free loopback port for the OAuth callback server. */
async function findFreePort() {
  const server = createServer()
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  const address = server.address()
  await new Promise((resolve) => {
    server.close(resolve)
    server.closeAllConnections?.()
  })
  return address.port
}

/** The blocked-registration message names the retry action and MCP setting. */
async function testBlockedRegistrationMessage() {
  const error = await registerClient(
    { registrationEndpoint: 'https://example.invalid/register', tokenEndpointAuthMethods: [] },
    'http://localhost:1234/callback',
    { fetchImpl: async () => new Response('<html>blocked</html>', { status: 403 }) },
  ).then(() => undefined, caught => caught)
  assert.ok(error instanceof Error, 'blocked registration rejects')
  assert.match(error.message, /Montrose blocked OAuth client registration \(HTTP 403\)/)
  assert.match(error.message, /montrose_connection with action connect/)
  assert.match(error.message, /app\.montrose\.io\/profil\/mcp/)
}

/** Run the test. */
async function main() {
  await testBlockedRegistrationMessage()

  const mock = await startMock()
  const callbackPort = await findFreePort()
  const browserDir = mkdtempSync(join(tmpdir(), 'montrose-browser-'))
  const browserLog = join(browserDir, 'opens.log')
  const browserScript = join(browserDir, 'open.sh')
  writeFileSync(browserScript, `#!/bin/sh\nprintf 'open\\n' >> '${browserLog}'\n`)
  chmodSync(browserScript, 0o755)
  const previousBrowser = process.env.BROWSER
  process.env.BROWSER = browserScript
  const browserOpens = () => {
    try {
      return readFileSync(browserLog, 'utf8').trim().split('\n').filter(Boolean).length
    } catch {
      return 0
    }
  }
  const credentials = createFakeCredentials()
  const manager = createFakeManager()
  const tools = new Map()
  const cleanups = []
  const loggerMessages = []
  const ctx = {
    logger: {
      info: message => loggerMessages.push(message),
      warn: message => loggerMessages.push(message),
      error: message => loggerMessages.push(message),
    },
    credentials,
    mcpManager: manager,
    tools: {
      register(definition) {
        tools.set(definition.name, definition)
        return () => tools.delete(definition.name)
      },
    },
    effect(execute) {
      const disposer = execute()
      cleanups.push(disposer)
      return disposer
    },
  }

  await apply(ctx, {
    mcpUrl: `${mock.baseUrl}/mcp`,
    autoOpenBrowser: true,
    callbackPort,
  })

  try {
    const tool = tools.get('montrose_connection')
    assert.ok(tool, 'montrose_connection is registered')

    const signingIn = await waitFor(async () => {
      const result = await tool.execute({ action: 'status' })
      if (result.state === 'error') throw new Error(`sign-in failed to start: ${result.message}`)
      return result.state === 'signing-in' ? result : undefined
    }, { label: 'signing-in state' })
    assert.ok(signingIn.authorizationUrl.startsWith(`${mock.baseUrl}/authorize?`))
    await waitFor(() => (browserOpens() >= 1 ? true : undefined), { label: 'initial browser open' })
    assert.equal(browserOpens(), 1, 'the automatic sign-in opens the browser once')

    const authorization = await fetchWithTimeout(signingIn.authorizationUrl, { redirect: 'manual' })
    assert.equal(authorization.status, 302)
    const callback = new URL(authorization.headers.get('location'))
    const callbackResponse = await fetchWithTimeout(callback)
    assert.equal(callbackResponse.status, 200, await callbackResponse.text())

    await waitFor(() => manager.registrations.get('montrose'), { label: 'MCP registration' })
    let record = await credentials.readRecord('montrose-mcp/oauth')
    assert.equal(record.payload.accessToken, 'access-1')
    assert.equal(record.payload.refreshToken, 'refresh-1')
    assert.equal(mock.state.registerCount, 1)
    assert.equal(mock.state.lastAuthorization.resource, mock.baseUrl)
    assert.equal(mock.state.lastAuthorization.scope, 'mcp')

    const bridgeUrl = manager.registrations.get('montrose').url
    const headers = {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
    }
    const initialize = await fetchWithTimeout(bridgeUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-06-18',
          capabilities: {},
          clientInfo: { name: 'test', version: '0' },
        },
      }),
    })
    assert.equal(initialize.status, 200, await initialize.text())
    assert.equal(initialize.headers.get('mcp-session-id'), 'test-session')

    const listBefore = await fetchWithTimeout(bridgeUrl, {
      method: 'POST',
      headers: { ...headers, 'mcp-session-id': 'test-session' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
    })
    const listBeforeText = await listBefore.text()
    assert.equal(listBefore.status, 200, listBeforeText)
    assert.equal(JSON.parse(listBeforeText).result.tools[0].name, 'get_user_accounts')

    mock.validAccessTokens.delete('access-1')
    mock.state.revoked.push('access-1')
    const listAfter = await fetchWithTimeout(bridgeUrl, {
      method: 'POST',
      headers: { ...headers, 'mcp-session-id': 'test-session' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/list', params: {} }),
    })
    const listAfterText = await listAfter.text()
    assert.equal(listAfter.status, 200, listAfterText)
    assert.equal(JSON.parse(listAfterText).result.tools[0].name, 'get_user_accounts')
    assert.equal(mock.state.refreshCount, 1)
    record = await credentials.readRecord('montrose-mcp/oauth')
    assert.equal(record.payload.accessToken, 'access-2')
    assert.equal(record.payload.refreshToken, 'refresh-2')

    const disconnected = await tool.execute({ action: 'disconnect' })
    assert.equal(disconnected.state, 'signed-out')
    assert.equal(manager.registrations.has('montrose'), false)
    record = await credentials.readRecord('montrose-mcp/oauth')
    assert.equal(record.payload.accessToken, undefined)
    assert.equal(record.payload.refreshToken, undefined)
    assert.equal(record.payload.clientId, 'client-1')
    assert.equal(mock.state.registerCount, 1, 'disconnect keeps the client registration')

    const reconnecting = await tool.execute({ action: 'connect' })
    assert.equal(reconnecting.state, 'signing-in')
    assert.ok(reconnecting.authorizationUrl)
    await waitFor(() => (browserOpens() >= 2 ? true : undefined), { label: 'explicit browser open' })
    assert.equal(browserOpens(), 2, 'connect opens the browser once')
    const secondAuthorization = await fetchWithTimeout(reconnecting.authorizationUrl, { redirect: 'manual' })
    assert.equal(secondAuthorization.status, 302)
    const secondCallback = await fetchWithTimeout(new URL(secondAuthorization.headers.get('location')))
    assert.equal(secondCallback.status, 200, await secondCallback.text())
    await waitFor(() => manager.registrations.get('montrose'), { label: 'second MCP registration' })
    record = await credentials.readRecord('montrose-mcp/oauth')
    assert.equal(record.payload.accessToken, 'access-3')
    assert.equal(mock.state.registerCount, 1, 're-sign-in reuses the registered OAuth client')

    // A rejected access token whose refresh also fails must start exactly one
    // new sign-in, not one per layer that notices the failure.
    mock.validAccessTokens.delete('access-3')
    mock.state.failRefresh = true
    const rejected = await fetchWithTimeout(manager.registrations.get('montrose').url, {
      method: 'POST',
      headers: { ...headers, 'mcp-session-id': 'test-session' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/list', params: {} }),
    })
    assert.equal(rejected.status, 401, await rejected.text())
    const reauth = await waitFor(async () => {
      const result = await tool.execute({ action: 'status' })
      return result.state === 'signing-in' ? result : undefined
    }, { label: 're-authentication pending' })
    assert.ok(reauth.authorizationUrl)
    await waitFor(() => (browserOpens() >= 3 ? true : undefined), { label: 're-authentication browser open' })
    await new Promise(resolve => setTimeout(resolve, 300))
    assert.equal(browserOpens(), 3, 'a refresh failure opens one browser window')
    assert.equal(mock.state.registerCount, 1, 're-authentication reuses the client registration')

    console.log('PASS montrose-mcp integration test')
    console.log('  registrations:', mock.state.registerCount)
    console.log('  refreshes:', mock.state.refreshCount)
    console.log('  browser opens:', browserOpens())
  } finally {
    for (const disposer of cleanups.reverse()) await disposer?.()
    await mock.close()
    if (previousBrowser === undefined) delete process.env.BROWSER
    else process.env.BROWSER = previousBrowser
    rmSync(browserDir, { recursive: true, force: true })
  }
}

main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
