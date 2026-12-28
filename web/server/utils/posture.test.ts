import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  hasBeenChecked, headline, intelSummary, MAX_STEPS, nextSteps, type Posture, publishedSeverity, verdict,
} from '../../utils/posture.ts'

const facets = (counts: Record<string, number>) =>
  Object.fromEntries(Object.entries(counts).map(([k, total]) => [k, { total, matching: total }]))

function posture(over: Partial<Posture> = {}): Posture {
  return {
    findings: { group_count: 0, facets: {} },
    coverage: { assets_total: 2, assets_fresh: 2, assets_never_scanned: 0 },
    sources: [{ name: 'osv:pypi', never_succeeded: false, age_seconds: 60 }],
    nodes: [{ id: 'n1', collection: { failing: [] } }],
    model: { reachable: true, model_available: true },
    unclassified: { asset_count: 0, group_count: 0 },
    ...over,
  }
}
const ids = (p: Posture) => nextSteps(p).map(s => s.id)

test('unassessed findings are never reported as clear', () => {
  const p = posture({ findings: { group_count: 14, facets: facets({ waiting: 14 }) } })
  assert.equal(verdict(p), 'unassessed')
  assert.equal(headline(p), '14 findings have not been assessed, so this is not an all-clear.')
})

test('only fully assessed findings below the band are clear', () => {
  assert.equal(verdict(posture({ findings: { group_count: 3, facets: facets({ cleared: 3 }) } })), 'clear')
})

test('findings that need a decision lead, and the unassessed rest is still said', () => {
  const p = posture({ findings: { group_count: 5, facets: facets({ needs_attention: 1, waiting: 4 }) } })
  assert.equal(headline(p), '1 finding needs a decision, and 4 more have not been assessed.')
  assert.deepEqual(ids(p).slice(0, 2), ['decide', 'review'])
})

test('an empty list is unchecked without an inventory or a feed, and no matches with both', () => {
  assert.equal(verdict(posture()), 'no-matches')
  assert.equal(verdict(posture({ sources: [] })), 'unchecked')
  assert.equal(verdict(posture({ coverage: { assets_total: 1, assets_never_scanned: 1 } })), 'unchecked')
  assert.equal(hasBeenChecked(null, null), false)
})

test('findings held out of the list are not reported as no matches', () => {
  const p = posture({ findings: { group_count: 0, facets: {}, baseline_group_count: 14 } })
  assert.equal(verdict(p), 'held')
  assert.match(headline(p), /14 findings are held back/)
})

test('an answer that could not be read is unknown, not clean, and invents no steps', () => {
  const p = posture({
    findings: null, coverage: null, sources: null, nodes: null, model: null, unclassified: null,
  })
  assert.equal(verdict(p), 'unknown')
  assert.deepEqual(nextSteps(p), [])
  assert.equal(verdict(posture({ sources: null })), 'unknown')
})

test('a missing AI model is named as the reason findings stay unassessed', () => {
  const findings = { group_count: 1, facets: facets({ waiting: 1 }) }
  const why = (model: any) => nextSteps(posture({ findings, model })).find(s => s.id === 'review')?.why
  assert.match(why({ reachable: false }) ?? '', /AI model is not answering/)
  assert.match(why({ reachable: true, model_available: false }) ?? '', /not available/)
  assert.doesNotMatch(why({ reachable: true, model_available: true }) ?? '', /AI model/)
  assert.doesNotMatch(why(null) ?? '', /AI model/)
})

test('a new installation is told to connect a host, then fetch data', () => {
  const p = posture({ coverage: { assets_total: 0 }, nodes: [], sources: [] })
  assert.deepEqual(ids(p), ['connect', 'feeds'])
})

test('a failed check is named in plain words and links to its host', () => {
  const p = posture({
    nodes: [
      { id: 'n1', collection: { failing: ['inspect_docker'] } },
      { id: 'gone', revoked: true, collection: { failing: ['list_ports'] } },
    ],
  })
  const step = nextSteps(p).find(s => s.id === 'checks')
  assert.equal(step?.to, '/nodes/n1')
  assert.match(step?.why ?? '', /^Athena could not check Docker containers,/)
})

test('the list never grows past its limit', () => {
  const p = posture({
    findings: { group_count: 2, facets: facets({ needs_attention: 1, waiting: 1 }) },
    coverage: { assets_total: 3, assets_never_scanned: 1 },
    sources: [],
    nodes: [{ id: 'n1', collection: { failing: ['list_ports'] } }],
    unclassified: { asset_count: 1, group_count: 1 },
  })
  assert.equal(nextSteps(p).length, MAX_STEPS)
})

test('one feed that never succeeded does not read as none', () => {
  const sources = [{ never_succeeded: false, age_seconds: 60 }, { never_succeeded: true, age_seconds: null }]
  assert.equal(intelSummary({ sources, any_source_stale: true }).text, '1 of 2 feeds never fetched')
  assert.equal(intelSummary({ sources: [] }).text, 'never fetched')
  assert.deepEqual(intelSummary({ sources: [sources[0]], any_source_stale: false }), { text: '1m old', warn: false })
  assert.equal(intelSummary(null).text, 'state unknown')
})

test('an all-clear still says what is held back', () => {
  const p = posture({ findings: { group_count: 1, facets: facets({ cleared: 1 }), baseline_group_count: 1 } })
  assert.match(headline(p), / 1 more is held back\.$/)
})

test('published severity follows the score first, as the queue ranks it', () => {
  assert.equal(publishedSeverity(8, 'MEDIUM'), 'high')
  assert.equal(publishedSeverity(null, 'LOW'), 'low')
  assert.equal(publishedSeverity(null, 'unknown'), null)
  assert.equal(publishedSeverity(), null)
})
