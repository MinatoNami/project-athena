export default defineEventHandler(async (event) => {
  const config = useRuntimeConfig()
  const method = event.method

  const refusal = crossSiteRefusal({
    method,
    origin: getHeader(event, 'origin'),
    referer: getHeader(event, 'referer'),
    requestedBy: getHeader(event, REQUESTED_BY_HEADER),
    expectedOrigin: expectedOrigin(config.dashboardOrigin, getRequestURL(event).origin),
  })
  if (refusal) {
    setResponseStatus(event, 403)
    return { detail: refusal }
  }

  const path = safeProxyPath(getRouterParam(event, 'path') || '')
  if (path === null) {
    setResponseStatus(event, 404)
    return { detail: 'Not found' }
  }
  const target = `${config.athenaApiUrl}/api/v1/${path}${getRequestURL(event).search}`

  const cookie = getHeader(event, 'cookie')
  const client = clientAddress({
    peer: event.node.req.socket?.remoteAddress,
    forwardedFor: getHeader(event, 'x-forwarded-for'),
    trusted: trustedProxiesFor(config.trustedProxies),
  })
  const idempotencyKey = getHeader(event, 'idempotency-key')
  const body =
    method === 'GET' || method === 'HEAD'
      ? undefined
      : await readRawBody(event).catch(() => undefined)

  const response = await fetch(target, {
    method,
    headers: upstreamHeaders({
      contentType: getHeader(event, 'content-type'),
      cookie,
      idempotencyKey,
      clientIp: client,
    }),
    body,
    redirect: 'manual',
  })

  const mount = cookieMount(config.app.baseURL)
  for (const c of response.headers.getSetCookie?.() ?? []) {
    appendHeader(event, 'set-cookie', scopeCookie(c, mount))
  }

  setResponseStatus(event, response.status)
  for (const [name, value] of Object.entries(forwardedHeaders(response.headers))) {
    setHeader(event, name, value)
  }
  const contentType = response.headers.get('content-type') || 'application/json'
  setHeader(event, 'content-type', contentType)

  if (contentType.includes('text/event-stream')) {
    return sendStream(event, response.body as unknown as ReadableStream)
  }
  return response.text()
})
