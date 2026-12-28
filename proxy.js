/**
 * A loopback Streamable HTTP forwarder. DSH's MCP client connects to this
 * server without authentication; the forwarder adds the Montrose bearer token
 * to every upstream request and retries once after a token refresh.
 */

import { randomBytes } from 'node:crypto'
import { createServer } from 'node:http'
import { Readable } from 'node:stream'
import { pipeline } from 'node:stream/promises'

/** Headers that describe one hop rather than the MCP message. */
const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
])

/** Fetch response headers that must not be copied to the local response. */
const DROP_RESPONSE_HEADERS = new Set([
  ...HOP_BY_HOP,
  'content-encoding',
  'content-length',
  'set-cookie',
])

/**
 * Send a short text response when no upstream response is available.
 * @param response - the local server response.
 * @param status - HTTP status code.
 * @param message - plain-text body.
 */
function sendText(response, status, message) {
  if (response.headersSent) {
    response.destroy()
    return
  }
  response.writeHead(status, { 'content-type': 'text/plain; charset=utf-8' })
  response.end(message)
}

/**
 * Copy request headers into a Fetch Headers object, removing hop-by-hop and
 * transport-owned headers.
 * @param request - the incoming Node request.
 * @returns headers safe to send upstream.
 */
function upstreamHeaders(request) {
  const headers = new Headers()
  for (const [name, value] of Object.entries(request.headers)) {
    if (value === undefined) continue
    const lower = name.toLowerCase()
    if (lower === 'host' || lower === 'authorization' || lower === 'accept-encoding') continue
    if (HOP_BY_HOP.has(lower) || lower === 'content-length') continue
    headers.set(name, Array.isArray(value) ? value.join(', ') : value)
  }
  return headers
}

/**
 * Read an incoming request body as a buffer.
 * @param request - the incoming Node request.
 * @returns the body, or undefined for methods that carry none.
 */
async function requestBody(request) {
  if (request.method === 'GET' || request.method === 'HEAD') return undefined
  const chunks = []
  for await (const chunk of request) chunks.push(chunk)
  return Buffer.concat(chunks)
}

/**
 * Start the loopback MCP forwarder.
 * @param options - target endpoint, token source, and auth-failure callback.
 * @param options.targetUrl - the Montrose MCP endpoint.
 * @param options.getAccessToken - returns a bearer token; receives `{ force }`.
 * @param options.onAuthRequired - called when no token can be obtained or the
 *   upstream still answers 401 after one refresh.
 * @param options.isAuthError - classifies a token-source failure as auth.
 * @returns the authenticated local URL and a close function.
 */
export async function startBridgeServer({ targetUrl, getAccessToken, onAuthRequired, isAuthError }) {
  const target = new URL(targetUrl)
  const secret = randomBytes(18).toString('base64url')
  const path = `/mcp/${secret}`
  const activeControllers = new Set()

  /**
   * Forward one request, retrying once after a forced token refresh.
   * @param request - the incoming Node request.
   * @param response - the local server response.
   * @param incomingUrl - the parsed local request URL.
   * @param body - the buffered request body.
   */
  async function handleRequest(request, response, incomingUrl, body) {
    const controller = new AbortController()
    activeControllers.add(controller)
    response.on('close', () => {
      activeControllers.delete(controller)
      if (!response.writableEnded) controller.abort()
    })

    try {
      const upstream = new URL(target)
      upstream.search = incomingUrl.search || upstream.search
      const baseHeaders = upstreamHeaders(request)

      const fail = (error, status = 401) => {
        const message = error instanceof Error ? error.message : String(error)
        sendText(response, status, message)
      }

      let token
      try {
        token = await getAccessToken({ force: false })
      } catch (error) {
        if (isAuthError(error)) {
          void Promise.resolve(onAuthRequired(error)).catch(() => {})
          fail(error, 401)
        } else {
          fail(error, 502)
        }
        return
      }

      const send = async (accessToken) => {
        const headers = new Headers(baseHeaders)
        headers.set('authorization', `Bearer ${accessToken}`)
        return fetch(upstream, {
          method: request.method,
          headers,
          body,
          redirect: 'manual',
          signal: controller.signal,
        })
      }

      let upstreamResponse = await send(token)
      if (upstreamResponse.status === 401) {
        await upstreamResponse.body?.cancel().catch(() => {})
        try {
          token = await getAccessToken({ force: true })
        } catch (error) {
          if (isAuthError(error)) {
            void Promise.resolve(onAuthRequired(error)).catch(() => {})
            fail(error, 401)
          } else {
            fail(error, 502)
          }
          return
        }
        upstreamResponse = await send(token)
        if (upstreamResponse.status === 401) {
          await upstreamResponse.body?.cancel().catch(() => {})
          void Promise.resolve(onAuthRequired(new Error('Montrose rejected the refreshed access token'))).catch(() => {})
          fail(new Error('Montrose rejected the refreshed access token'), 401)
          return
        }
      }

      const headers = {}
      for (const [name, value] of upstreamResponse.headers) {
        if (DROP_RESPONSE_HEADERS.has(name.toLowerCase())) continue
        headers[name] = value
      }
      response.writeHead(upstreamResponse.status, headers)
      response.flushHeaders?.()

      if (upstreamResponse.body === null || request.method === 'HEAD'
        || upstreamResponse.status === 204 || upstreamResponse.status === 304) {
        await upstreamResponse.body?.cancel().catch(() => {})
        response.end()
        return
      }

      await pipeline(Readable.fromWeb(upstreamResponse.body), response)
    } catch (error) {
      if (controller.signal.aborted) return
      if (!response.headersSent) {
        sendText(response, 502, `Montrose bridge error: ${error instanceof Error ? error.message : String(error)}`)
      } else {
        response.destroy()
      }
    } finally {
      activeControllers.delete(controller)
    }
  }

  const handler = (request, response) => {
    let incomingUrl
    try {
      incomingUrl = new URL(request.url ?? '/', 'http://127.0.0.1')
    } catch {
      sendText(response, 400, 'Invalid request URL')
      return
    }
    if (incomingUrl.pathname !== path && incomingUrl.pathname !== `${path}/`) {
      sendText(response, 404, 'Not found')
      return
    }
    void (async () => {
      try {
        const body = await requestBody(request)
        await handleRequest(request, response, incomingUrl, body)
      } catch (error) {
        sendText(response, 502, `Montrose bridge error: ${error instanceof Error ? error.message : String(error)}`)
      }
    })()
  }
  const server = createServer(handler)

  await new Promise((resolve, reject) => {
    const onError = (error) => {
      server.off('listening', onListening)
      reject(error)
    }
    const onListening = () => {
      server.off('error', onError)
      resolve()
    }
    server.once('error', onError)
    server.once('listening', onListening)
    server.listen(0, '127.0.0.1')
  })

  const address = server.address()
  const port = typeof address === 'object' && address !== null ? address.port : undefined
  if (port === undefined) {
    server.close()
    throw new Error('Montrose bridge could not bind a loopback port')
  }

  return {
    url: `http://127.0.0.1:${port}${path}`,
    /**
     * Stop accepting requests and abort active upstream streams.
     * @returns a promise that settles after the server closes.
     */
    async close() {
      for (const controller of activeControllers) controller.abort()
      await new Promise((resolve) => {
        server.close(() => resolve())
        server.closeAllConnections?.()
      })
    },
  }
}
