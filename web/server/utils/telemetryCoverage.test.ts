import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  ATTACK_TACTICS,
  completeness,
  formatDuration,
  gapSummary,
  loadOptional,
  parseSources,
  parseTactics,
  sourceFreshness,
  tacticRows,
} from '../../utils/telemetryCoverage.ts'
import { actionCount, chainVerdict, closeoutPath, days, executorLines, screenLabel, techniqueLabel } from '../../utils/closeout.ts'

const NOW = Date.parse('2026-12-21T12:00:00Z')

const source = (over: Record<string, unknown> = {}) => ({
  source: 'tetragon',
  kind: 'process',
  last_event_at: '2026-12-21T11:58:00Z',
  last_ingest_at: '2026-12-21T11:59:00Z',
  accepted: 10,
  rejected: 0,
  over_budget: 0,
  gaps: [],
  state: 'fresh',
  asset_id: null,
  complete: true,
  ...over,
})

test('sources parse from a bare list or a wrapped one and drop malformed rows', () => {
  const wrapped = parseSources({ sources: [source(), { kind: 'nameless' }, 'junk'] })
  assert.equal(wrapped?.length, 1)
  assert.deepEqual(parseSources([source({ source: 'zeek' }), source()])?.map(s => s.source), ['tetragon', 'zeek'])
  assert.equal(parseSources({ nope: true }), null)
  assert.equal(parseSources(null), null)
})

test('missing counts and times stay unknown rather than becoming zero', () => {
  const [s] = parseSources([{ source: 'falco', accepted: 'lots', rejected: -1, last_event_at: 'yesterday' }])!
  assert.equal(s.accepted, null)
  assert.equal(s.rejected, null)
  assert.equal(s.over_budget, null)
  assert.equal(s.last_event_at, null)
  assert.deepEqual(s.gaps, [])
})

test('a source that never sent anything is never, not fresh', () => {
  const [s] = parseSources([source({ last_event_at: null, last_ingest_at: null })])!
  assert.equal(sourceFreshness(s, NOW), 'never')
})

test('an open gap means the source is silent even with a recent event', () => {
  const [s] = parseSources([source({ gaps: [{ start: '2026-12-21T11:59:30Z', end: null }] })])!
  assert.equal(sourceFreshness(s, NOW), 'silent')
})

test('the server state decides never and stale before the client clock does', () => {
  const [never] = parseSources([source({ state: 'never' })])!
  const [stale] = parseSources([source({ state: 'stale', complete: false })])!
  assert.equal(sourceFreshness(never, NOW), 'never')
  assert.equal(sourceFreshness(stale, NOW), 'stale')
})

test('gap reasons from the API are kept and counted, unknown ones are not dropped', () => {
  const [s] = parseSources([source({
    complete: false,
    gaps: [
      { start: '2026-12-21T09:00:00Z', end: '2026-12-21T09:10:00Z', reason: 'silence' },
      { start: '2026-12-21T09:20:00Z', end: '2026-12-21T09:30:00Z', reason: 'over_budget' },
      { start: '2026-12-21T09:40:00Z', end: '2026-12-21T09:50:00Z', reason: 'silence' },
      { start: '2026-12-20T00:00:00Z', end: '2026-12-20T01:00:00Z', reason: 'expired' },
      { start: '2026-12-20T02:00:00Z', end: '2026-12-20T03:00:00Z', reason: 'unobserved' },
      { start: '2026-12-20T04:00:00Z', end: '2026-12-20T05:00:00Z', reason: '<b>odd</b>' },
    ],
  })])!
  assert.deepEqual(s.gaps.map(g => g.reason), ['silence', 'over_budget', 'silence', 'expired', 'unobserved', 'unknown'])
  const summary = gapSummary(s.gaps, NOW)
  assert.deepEqual(summary.reasons.map(r => [r.reason, r.count]), [
    ['unobserved', 1], ['silence', 2], ['over_budget', 1], ['expired', 1], ['unknown', 1],
  ])
  assert.equal(summary.reasons.find(r => r.reason === 'expired')!.label, 'past retention')
})

test('only a fresh source the server calls complete with no gaps renders as complete', () => {
  const [ok] = parseSources([source()])!
  assert.deepEqual(completeness(ok), { complete: true, label: 'complete' })
  const [claimed] = parseSources([source({
    gaps: [{ start: '2026-12-21T09:00:00Z', end: '2026-12-21T09:10:00Z', reason: 'silence' }],
  })])!
  assert.equal(completeness(claimed).complete, false)
  assert.match(completeness(claimed).label, /gaps/)
  const [stale] = parseSources([source({ state: 'stale', complete: false })])!
  assert.match(completeness(stale).label, /^incomplete: quiet/)
  const [unstated] = parseSources([source({ state: undefined, complete: undefined })])!
  assert.equal(unstated.complete, false)
  assert.equal(completeness(unstated).complete, false)
  const [truthy] = parseSources([source({ complete: 'yes' })])!
  assert.equal(completeness(truthy).complete, false)
})

test('freshness turns stale past the window', () => {
  const [recent] = parseSources([source()])!
  const [old] = parseSources([source({ last_event_at: '2026-12-21T10:00:00Z', last_ingest_at: '2026-12-21T10:00:00Z' })])!
  assert.equal(sourceFreshness(recent, NOW), 'fresh')
  assert.equal(sourceFreshness(old, NOW), 'stale')
})

test('gaps add up, with an open gap running to now', () => {
  const summary = gapSummary(
    [
      { start: '2026-12-21T10:00:00Z', end: '2026-12-21T10:30:00Z', reason: 'silence' },
      { start: '2026-12-21T11:00:00Z', end: null, reason: 'silence' },
    ],
    NOW,
  )
  assert.deepEqual(
    { count: summary.count, open: summary.open, totalMs: summary.totalMs },
    { count: 2, open: true, totalMs: 90 * 60000 },
  )
  assert.equal(formatDuration(summary.totalMs), '2h')
  assert.equal(formatDuration(45 * 60000), '45m')
  assert.equal(formatDuration(3 * 3600000), '3h')
  assert.equal(formatDuration(72 * 3600000), '3d')
})

test('every ATT&CK tactic is listed, and an unreported one is not observed rather than zero', () => {
  const rows = tacticRows(parseTactics({ tactics: [
    { tactic: 'execution', techniques_total: 10, techniques_covered: 4, rules: 7 },
    { tactic: 'impact', techniques_total: 0, techniques_covered: 0 },
    { tactic: 'custom-tactic', techniques_total: 2, techniques_covered: 1 },
  ] })!)
  assert.equal(rows.length, ATTACK_TACTICS.length + 1)
  assert.equal(rows.at(-1)?.tactic, 'custom-tactic')
  const execution = rows.find(r => r.tactic === 'execution')!
  assert.equal(execution.ratio, 0.4)
  assert.equal(execution.label, '4 of 10 techniques')
  assert.equal(rows.find(r => r.tactic === 'persistence')!.label, 'not observed')
  assert.equal(rows.find(r => r.tactic === 'impact')!.ratio, null)
})

test('an endpoint that does not exist yet is unavailable, not empty', async () => {
  const missing = await loadOptional(() => Promise.reject({ statusCode: 404 }), parseSources)
  assert.equal(missing.state, 'unavailable')
  assert.match((missing as { reason: string }).reason, /does not provide/)
  const broken = await loadOptional(() => Promise.reject(new Error('boom')), parseSources)
  assert.equal(broken.state, 'unavailable')
  const odd = await loadOptional(() => Promise.resolve({ weird: 1 }), parseSources)
  assert.equal(odd.state, 'unavailable')
  const ok = await loadOptional(() => Promise.resolve([source()]), parseSources)
  assert.equal(ok.state, 'available')
})

test('the close-out chain verdict never calls an unverified report intact', () => {
  assert.equal(chainVerdict({ status: 'no_events', intact: null, checked: 0, note: '' }).state, 'unknown')
  assert.equal(chainVerdict({ status: 'broken', intact: false, checked: 3, broken_at: 9, note: '' }).state, 'bad')
  const good = chainVerdict({ status: 'intact', intact: true, checked: 4, first_seq: 2, last_seq: 5, note: '' })
  assert.equal(good.state, 'good')
  assert.match(good.text, /2–5/)
})

test('a technique without a catalogue name shows its bare id', () => {
  assert.equal(techniqueLabel({ id: 'T1046', name: null }), 'T1046')
  assert.equal(techniqueLabel({ id: 'T1046', name: 'Network Service Discovery' }), 'T1046 Network Service Discovery')
})

test('an unavailable action source says so instead of reporting zero', () => {
  assert.equal(actionCount({ source: 'executor', available: false, count: null, items: [], note: '' }), 'not available')
  assert.equal(actionCount({ source: 'audit', available: true, count: 0, items: [], note: '' }), 'none recorded')
  assert.equal(actionCount({ source: 'audit', available: true, count: 2, items: [{}, {}], note: '' }), '2')
  assert.equal(days(null), 'not reached')
  assert.equal(days(1.5), '1.5 d')
})

test('the close-out path encodes the finding id', () => {
  assert.equal(closeoutPath('a/b'), 'findings/a%2Fb/closeout')
  assert.equal(closeoutPath('x', 'markdown'), 'findings/x/closeout?format=markdown')
})

test('a telemetry event that was not fully screened never reads as screened', () => {
  assert.equal(screenLabel({ flagged: false, complete: false, rules: [] }), 'screening incomplete')
  assert.equal(screenLabel({ flagged: true, complete: true, rules: ['injection.override'] }), 'flagged: injection.override')
  assert.equal(screenLabel({ flagged: false, complete: true, rules: [] }), 'screened')
})

test('executor actions summarise changes, verification, rollbacks and playbooks', () => {
  const lines = executorLines({
    source: 'executor',
    available: true,
    count: 3,
    note: '',
    items: [
      { type: 'change_record', id: 'c1', action: 'apt.upgrade', target: 'asset:a', state: 'verified', verification_runs: [{ state: 'resolved' }], rollback: { rolled_back: false } },
      { type: 'change_record', id: 'c2', action: 'noop', target: 'asset:a', state: 'rolled_back', verification_runs: [], rollback: { rolled_back: true } },
      { type: 'playbook_run', id: 'p1', name: 'Contain', version: 2, state: 'completed', steps: [{ outcome: 'success' }, { outcome: 'failure' }] },
    ],
  })
  assert.deepEqual(lines.map((l) => l.verification), ['verification resolved', 'not verified', '1 of 2 steps succeeded'])
  assert.equal(lines[1].text, 'noop on asset:a: rolled_back, rolled back')
  assert.deepEqual(executorLines({ source: 'audit', available: true, count: 1, note: '', items: [{ id: 'x' }] }), [])
})
