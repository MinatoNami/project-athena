import assert from 'node:assert/strict'
import { test } from 'node:test'
import { safeProxyPath } from './proxyPath.ts'

const CORE = 'http://api:8000'

function target(path: string): string {
  return new URL(`${CORE}/api/v1/${path}`).pathname
}

test('ordinary API paths pass unchanged', () => {
  for (const path of [
    '',
    'findings',
    'nodes/3f2a5c1e-0000-4000-8000-000000000000/tasks',
    'kind-findings/pkg%3Anpm%40left-pad',
    'auth/mfa/enrol',
    'findings/abc..def',
    'files/.bashrc',
  ]) {
    assert.equal(safeProxyPath(path), path, path)
  }
})

test('the attack works against fetch without the check', () => {
  assert.equal(target('%2e%2e/%2e%2e/metrics'), '/metrics')
  assert.equal(target('..\\..\\healthz'), '/healthz')
})

test('dot segments are refused in every spelling', () => {
  for (const path of [
    '..',
    '.',
    '../metrics',
    'nodes/../../metrics',
    '%2e%2e/%2e%2e/metrics',
    '%2E%2E/%2E%2E/metrics',
    '.%2e/.%2e/metrics',
    '%2e./healthz',
    'nodes/%2e/tasks',
  ]) {
    assert.equal(safeProxyPath(path), null, path)
  }
})

test('backslashes, encoded slashes, empty segments and controls are refused', () => {
  for (const path of [
    '..\\..\\healthz',
    'nodes\\tasks',
    'nodes%5Ctasks',
    'nodes%2F..%2F..%2Fmetrics',
    'nodes%2ftasks',
    'nodes//tasks',
    '/metrics',
    'nodes/',
    'nodes%00/tasks',
    'nodes%0a',
    'bad%zz',
    'a/'.repeat(1100),
  ]) {
    assert.equal(safeProxyPath(path), null, path)
  }
})

test('everything the check lets through stays under /api/v1', () => {
  for (const path of ['findings', 'abc..def', '.bashrc', '%252e%252e/metrics', '...']) {
    assert.equal(safeProxyPath(path), path)
    assert.ok(target(path).startsWith('/api/v1/'), path)
  }
})
