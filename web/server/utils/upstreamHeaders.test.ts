import assert from 'node:assert/strict'
import { test } from 'node:test'
import { upstreamHeaders } from './upstreamHeaders.ts'

test('the resolved client address is forwarded to core', () => {
  const headers = upstreamHeaders({ clientIp: '203.0.113.9' })
  assert.equal(headers['x-athena-client-ip'], '203.0.113.9')
})

test('no client header is sent when the address is unknown', () => {
  const headers = upstreamHeaders({ clientIp: null })
  assert.equal('x-athena-client-ip' in headers, false)
})

test('only the allowlisted request headers are built', () => {
  const headers = upstreamHeaders({
    contentType: 'application/json',
    cookie: 'athena_session=abc',
    idempotencyKey: 'k1',
    clientIp: '203.0.113.9',
  })
  assert.deepEqual(Object.keys(headers).sort(), ['content-type', 'cookie', 'idempotency-key', 'x-athena-client-ip'])
})

test('the content type defaults to JSON', () => {
  assert.equal(upstreamHeaders({ clientIp: null })['content-type'], 'application/json')
})
