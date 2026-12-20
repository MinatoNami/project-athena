import assert from 'node:assert/strict'
import { test } from 'node:test'
import { forwardedHeaders } from './forwardedHeaders.ts'

test('a step-up refusal keeps its X-Athena-Step-Up header', () => {
  const response = new Response('{}', { status: 403, headers: { 'X-Athena-Step-Up': 'required' } })
  assert.deepEqual(forwardedHeaders(response.headers), { 'x-athena-step-up': 'required' })
})

test('an MFA lockout keeps its Retry-After header', () => {
  const response = new Response('{}', { status: 429, headers: { 'Retry-After': '300' } })
  assert.deepEqual(forwardedHeaders(response.headers), { 'retry-after': '300' })
})

test('a replayed response keeps its marker', () => {
  const response = new Response('{}', { headers: { 'Idempotent-Replayed': 'true' } })
  assert.deepEqual(forwardedHeaders(response.headers), { 'idempotent-replayed': 'true' })
})

test('other headers are not forwarded', () => {
  const response = new Response('{}', { headers: { 'X-Other': '1', 'Set-Cookie': 'a=b' } })
  assert.deepEqual(forwardedHeaders(response.headers), {})
})
