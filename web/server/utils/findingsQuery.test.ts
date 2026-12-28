import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { test } from 'node:test'
import { findingsApiParams, findingsRouteQuery, parseFindingsQuery } from '../../utils/findingsQuery.ts'
import { advancedGroups, isCurrent, MAIN } from '../../utils/navigation.ts'

test('a findings view survives the round trip through the URL', () => {
  const view = {
    q: 'CVE-2024-6345', program: 'pypi:pip', facets: ['unassessed', 'has_fix'], sort: 'recent' as const, include: ['baseline' as const],
  }
  assert.deepEqual(parseFindingsQuery(findingsRouteQuery(view)), view)
})

test('the default view adds nothing to the URL, and unknown values are ignored', () => {
  const plain = parseFindingsQuery({ show: 'nonsense', sort: 'sideways', include: 'x' })
  assert.deepEqual(plain, { q: '', program: '', facets: [], sort: 'risk', include: [] })
  assert.deepEqual(findingsRouteQuery(plain), {})
})

test('a view becomes the API filters', () => {
  assert.equal(
    findingsApiParams({ q: 'a b', program: 'npm:@x/y', facets: ['unassessed'], sort: 'risk', include: ['no_fix'] }),
    'limit=50&sort=risk&include_no_fix=true&q=a%20b&program=npm%3A%40x%2Fy&assessed=false',
  )
})

test('every navigation entry has a page, and only admins see the admin group', () => {
  const page = (to: string) => ['.vue', '/index.vue'].some(end =>
    existsSync(new URL(`../../pages${to === '/' ? '/index' : to}${end}`, import.meta.url)))
  const entries = [...MAIN, ...advancedGroups(true).flatMap(g => g.items)]
  for (const e of entries) assert.ok(page(e.to), `${e.to} has no page`)
  assert.equal(new Set(entries.map(e => e.to)).size, entries.length)
  assert.ok(!advancedGroups(false).some(g => g.label === 'Admin'))
})

test('every top-level page can be reached from the menu', () => {
  const reachable = ['/changes', ...MAIN.map(e => e.to), ...advancedGroups(true).flatMap(g => g.items.map(e => e.to))]
  for (const to of ['/queue', '/kind-findings', '/code', '/playbooks', '/assets', '/ai', '/coverage', '/intel',
    '/reports', '/metrics', '/activity', '/users', '/channels']) assert.ok(reachable.includes(to), to)
})

test('an entry is current on its own pages only', () => {
  const fixes = MAIN.find(e => e.to === '/approvals')!
  assert.ok(isCurrent(fixes, '/changes'))
  assert.ok(isCurrent({ to: '/findings' }, '/findings/123'))
  assert.ok(!isCurrent({ to: '/ai' }, '/aircraft'))
  assert.ok(!isCurrent({ to: '/' }, '/findings'))
})

test('the plain view orders by the rating it shows, and only when sorting by seriousness', () => {
  const view = parseFindingsQuery({})
  assert.equal(findingsApiParams(view, true), 'limit=50&sort=level&include_no_fix=true')
  assert.equal(findingsApiParams({ ...view, sort: 'recent' }, true), 'limit=50&sort=recent&include_no_fix=true')
  assert.equal(findingsApiParams(view), 'limit=50&sort=risk')
})
