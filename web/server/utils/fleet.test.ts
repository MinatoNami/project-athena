import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  canAdministerNodes,
  canOperateNodes,
  collectorProblems,
  collectorRows,
  collectorsLabel,
  collectorStateLabel,
  collectorsTone,
  countdown,
  degradation,
  findingBands,
  fleetApiPath,
  fleetRouteQuery,
  INSTALL_SYSTEMS,
  installCommand,
  enrolledNode,
  nodeCoreUrl,
  noFindingsText,
  parseFleetQuery,
  parseSummary,
  revokeConfirmed,
  silentNodeCount,
  statusLabel,
  statusTone,
  taskStateLabel,
} from '../../utils/fleet.ts'

const summary = (over: Record<string, number> = {}) =>
  parseSummary({ reporting: 3, late: 0, offline: 0, never_reported: 0, revoked: 1, total: 4, enrolled: 3, ...over })

test('statuses have readable labels and unknown values are not reporting', () => {
  assert.equal(statusLabel('never_reported'), 'never reported')
  assert.equal(statusLabel('reporting'), 'reporting')
  assert.equal(statusLabel('<b>'), 'unknown')
  assert.equal(statusTone('reporting'), 'good')
  assert.equal(statusTone('late'), 'warn')
  assert.equal(statusTone('offline'), 'bad')
  assert.equal(statusTone('never_reported'), 'bad')
  assert.equal(statusTone('revoked'), null)
  assert.equal(statusTone('bogus'), null)
})

test('the summary tolerates missing or malformed counts', () => {
  assert.equal(parseSummary(null), null)
  assert.deepEqual(parseSummary({ offline: '2', late: -1, total: 3.7 }), {
    reporting: 0, late: 0, offline: 0, never_reported: 0, revoked: 0, total: 3, enrolled: 0,
  })
})

test('no banner while every non-revoked node reports or is only late', () => {
  assert.equal(degradation(summary()), null)
  assert.equal(degradation(summary({ late: 2 })), null)
  assert.equal(degradation(null), null)
  assert.equal(silentNodeCount(summary({ late: 2 })), 0)
})

test('the banner names the count and the consequence for offline nodes', () => {
  const one = degradation(summary({ offline: 1 }))!
  assert.equal(one.count, 1)
  assert.equal(one.to, '/nodes?status=offline')
  assert.equal(one.text, '1 device offline: its software list is out of date, so new problems on it will not show up.')
  const two = degradation(summary({ offline: 2 }))!
  assert.equal(two.text, '2 devices offline: their software list is out of date, so new problems on them will not show up.')
})

test('never-reported nodes also raise the banner', () => {
  const never = degradation(summary({ never_reported: 1 }))!
  assert.equal(never.to, '/nodes?status=never_reported')
  assert.match(never.text, /^1 device has never reported: its software list is missing/)
  const both = degradation(summary({ offline: 1, never_reported: 2 }))!
  assert.equal(both.count, 3)
  assert.equal(both.to, '/nodes?status=offline')
  assert.match(both.text, /^1 device offline and 2 devices have never reported: their software list is out of date or missing/)
  assert.equal(silentNodeCount(summary({ offline: 1, never_reported: 2 })), 3)
})

test('fleet filters come from the URL and unknown statuses are dropped', () => {
  assert.deepEqual(parseFleetQuery({ status: 'offline', platform: ' linux ', q: ['web', 'x'] }), {
    status: 'offline', platform: 'linux', q: 'web',
  })
  assert.deepEqual(parseFleetQuery({ status: 'drop table' }), { status: '', platform: '', q: '' })
  assert.equal(parseFleetQuery({ q: 'a'.repeat(400) }).q.length, 255)
})

test('filters round-trip to the route and the API without empty values', () => {
  const f = { status: 'late' as const, platform: '', q: 'db 1' }
  assert.deepEqual(fleetRouteQuery(f), { status: 'late', q: 'db 1' })
  assert.equal(fleetApiPath(f), 'nodes?status=late&q=db+1')
  assert.equal(fleetApiPath({ status: '', platform: '', q: '  ' }), 'nodes')
})

const collection = {
  fresh: 8,
  expected: 10,
  failing: ['list_auth_events'],
  partial: ['list_binaries'],
  stale: [],
  not_observed: [],
  collectors: {
    list_processes: { state: 'fresh', completed_at: '2026-12-21T10:00:00Z', error: null },
    list_auth_events: { state: 'failed', completed_at: '2026-12-21T10:00:00Z', error: 'journal denied' },
    list_binaries: { state: 'partial', completed_at: '2026-12-21T10:00:00Z', error: 'timeout' },
    check_file_integrity: { state: 'not_requested', completed_at: null, error: null },
  },
}

test('collectors read as n of m and name the failing ones', () => {
  assert.equal(collectorsLabel(collection), '8 of 10')
  assert.equal(collectorsLabel(null), '—')
  assert.equal(collectorsTone(collection), 'bad')
  assert.equal(collectorsTone({ ...collection, failing: [] }), 'warn')
  assert.equal(collectorsTone({ ...collection, failing: [], fresh: 10 }), 'good')
  assert.deepEqual(collectorProblems(collection), ['list_auth_events failed', 'list_binaries partial'])
})

test('collector rows put problems first and not-requested last', () => {
  assert.deepEqual(collectorRows(collection).map(r => r.capability), [
    'list_auth_events', 'list_binaries', 'list_processes', 'check_file_integrity',
  ])
  assert.equal(collectorStateLabel('not_observed'), 'not observed yet')
  assert.equal(collectorStateLabel('x'), 'unknown')
  assert.deepEqual(collectorRows(null), [])
})

test('task states and finding bands', () => {
  assert.equal(taskStateLabel('dispatched'), 'sent to node')
  assert.equal(taskStateLabel(undefined), 'unknown')
  assert.deepEqual(findingBands({ low: 2, critical: 1, high: 0, weird: 3 }), [
    { severity: 'critical', count: 1 }, { severity: 'low', count: 2 }, { severity: 'unknown', count: 3 },
  ])
  assert.deepEqual(findingBands(null), [])
})

test('roles for node actions', () => {
  assert.equal(canOperateNodes({ role: 'operator' }), true)
  assert.equal(canOperateNodes({ role: 'viewer' }), false)
  assert.equal(canAdministerNodes({ role: 'operator' }), false)
  assert.equal(canAdministerNodes({ role: 'admin' }), true)
  assert.equal(canAdministerNodes(null), false)
})

test('revoke needs the exact node name typed', () => {
  assert.equal(revokeConfirmed('web-01', 'web-01'), true)
  assert.equal(revokeConfirmed(' web-01 ', 'web-01'), true)
  assert.equal(revokeConfirmed('WEB-01', 'web-01'), false)
  assert.equal(revokeConfirmed('', ''), false)
})

test('the enrolment countdown runs to zero and then reports expiry', () => {
  const now = Date.parse('2026-12-21T10:00:00Z')
  assert.deepEqual(countdown('2026-12-21T10:15:00Z', now), { seconds: 900, label: '15:00', expired: false })
  assert.deepEqual(countdown('2026-12-21T10:00:01.2Z', now), { seconds: 2, label: '0:02', expired: false })
  assert.deepEqual(countdown('2026-12-21T09:59:00Z', now), { seconds: 0, label: '0:00', expired: true })
  assert.equal(countdown(null, now).expired, true)
  assert.equal(countdown('not a date', now).expired, true)
})

test('the core URL prefers the node URL, then the dashboard origin', () => {
  assert.equal(nodeCoreUrl('https://core.internal:8443/'), 'https://core.internal:8443')
  assert.equal(nodeCoreUrl('  http://10.8.0.1:8000  '), 'http://10.8.0.1:8000')
  // No fallback to the dashboard: an unset value means a placeholder, never a wrong URL.
  assert.equal(nodeCoreUrl(''), '')
  assert.equal(nodeCoreUrl(undefined), '')
  assert.equal(nodeCoreUrl('javascript:alert(1)'), '')
  assert.equal(nodeCoreUrl("https://x'y"), '')
  // Agents sign the path they call, so a core URL with a path prefix breaks every request.
  assert.equal(nodeCoreUrl('https://athena.example.com/core'), '')
  assert.equal(nodeCoreUrl('https://user:pw@core.internal'), '')
  assert.equal(nodeCoreUrl('https://core.internal/?x=1'), '')
})

test('the install command quotes anything a shell would interpret', () => {
  assert.equal(
    installCommand('linux', 'https://core.example.com', 'abc_DEF-123'),
    'sudo ./install-node.sh --core https://core.example.com --token abc_DEF-123',
  )
  assert.equal(installCommand('linux', '', "a'b c"), `sudo ./install-node.sh --core '<core-url>' --token 'a'\\''b c'`)
  assert.equal(
    installCommand('macos-arm64', '', "a'b c"),
    `sudo deploy/node/install-node-macos.sh --core '<core-url>' --token 'a'\\''b c' --binary ./athena-node-darwin-arm64`,
  )
})

test('each Mac gets the macOS installer with the release file for its processor', () => {
  assert.equal(
    installCommand('macos-arm64', 'https://core.example.com', 'abc_DEF-123'),
    'sudo deploy/node/install-node-macos.sh --core https://core.example.com --token abc_DEF-123 --binary ./athena-node-darwin-arm64',
  )
  assert.equal(
    installCommand('macos-amd64', 'https://core.example.com', 'abc_DEF-123'),
    'sudo deploy/node/install-node-macos.sh --core https://core.example.com --token abc_DEF-123 --binary ./athena-node-darwin-amd64',
  )
})

test('install commands use only flags their installer accepts and never skip verification', () => {
  for (const { key } of INSTALL_SYSTEMS) {
    const command = installCommand(key, 'https://core.example.com', 'abc')
    const script = command.split(' ')[1]!.split('/').pop()!
    const installer = readFileSync(new URL(`../../../deploy/node/${script}`, import.meta.url), 'utf8')
    const flags = command.match(/--[a-z-]+/g) ?? []
    assert.ok(flags.length >= 2)
    for (const flag of flags) assert.match(installer, new RegExp(`^\\s+${flag}\\)`, 'm'), `${script} ${flag}`)
    assert.ok(!flags.includes('--skip-verify'))
  }
})

test('the README section the dialog sends Mac admins to for cosign exists', () => {
  const read = (path: string) => readFileSync(new URL(`../../../${path}`, import.meta.url), 'utf8')
  assert.match(read('web/components/AddNodeDialog.vue'), /“Installing cosign” in\s+<code>deploy\/node\/README\.md<\/code>/)
  assert.match(read('deploy/node/README.md'), /^## Installing cosign$/m)
})

test('interleaved enrolments complete only the dialog whose own token was consumed', () => {
  const status = (id: string, node: string | null) => ({
    id,
    expires_at: '2026-12-21T10:15:00Z',
    consumed_at: node ? '2026-12-21T10:01:00Z' : null,
    consumed_by_node: node ? { id: node, display_name: `host-${node}` } : null,
  })
  // Two dialogs are open; the second one's token enrols first.
  assert.equal(enrolledNode('token-a', status('token-a', null)), null)
  assert.equal(enrolledNode('token-b', status('token-b', 'b'))?.id, 'b')
  // A late answer about another token never completes this dialog.
  assert.equal(enrolledNode('token-a', status('token-b', 'b')), null)
  assert.equal(enrolledNode('token-a', status('token-a', 'a'))?.id, 'a')
  assert.equal(enrolledNode(null, status('token-a', 'a')), null)
  assert.equal(enrolledNode('token-a', null), null)
})

test('a host whose packages were never read is not shown as having no findings', () => {
  const collection = (state: string) => ({
    fresh: 0, expected: 1, failing: [], partial: [], stale: [], not_observed: [],
    collectors: { list_packages: { state, completed_at: null, error: null } },
  })
  assert.equal(noFindingsText({ status: 'reporting', collection: collection('fresh') }), 'none found')
  assert.equal(noFindingsText({ status: 'reporting', collection: collection('failed') }), 'not checked')
  assert.equal(noFindingsText({ status: 'never_reported', collection: null }), 'not checked')
})
