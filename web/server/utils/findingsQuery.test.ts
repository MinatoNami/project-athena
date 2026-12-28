import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { test } from 'node:test'
import { findingsApiParams, findingsRouteQuery, parseFindingsQuery } from '../../utils/findingsQuery.ts'
import { navGroups } from '../../utils/navigation.ts'

test('a findings view survives the round trip through the URL', () => {
  const view = {
    q: 'CVE-2024-6345', facets: ['unassessed', 'has_fix'], sort: 'recent' as const, include: ['baseline' as const],
  }
  assert.deepEqual(parseFindingsQuery(findingsRouteQuery(view)), view)
})

test('the default view adds nothing to the URL, and unknown values are ignored', () => {
  const plain = parseFindingsQuery({ show: 'nonsense', sort: 'sideways', include: 'x' })
  assert.deepEqual(plain, { q: '', facets: [], sort: 'risk', include: [] })
  assert.deepEqual(findingsRouteQuery(plain), {})
})

test('a view becomes the API filters', () => {
  assert.equal(
    findingsApiParams({ q: 'a b', facets: ['unassessed'], sort: 'risk', include: ['no_fix'] }),
    'limit=50&sort=risk&include_no_fix=true&q=a%20b&assessed=false',
  )
})

test('every navigation entry has a page, and only admins see the admin group', () => {
  const page = (to: string) => ['.vue', '/index.vue'].some(end =>
    existsSync(new URL(`../../pages${to === '/' ? '/index' : to}${end}`, import.meta.url)))
  const entries = navGroups(true).flatMap(g => g.items)
  for (const e of entries) assert.ok(page(e.to), `${e.to} has no page`)
  assert.equal(new Set(entries.map(e => e.to)).size, entries.length)
  assert.ok(!navGroups(false).some(g => g.label === 'Admin'))
})
