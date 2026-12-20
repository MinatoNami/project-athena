import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  FINDING_KINDS, FINDING_KIND_LABELS, findingKindFilter, findingKindTag, findingStateFilter,
  isUrgentKind, subjectLabel,
} from '../../utils/findingKinds.ts'

test('every recordable finding kind the API serves has a label', () => {
  assert.deepEqual(
    [...FINDING_KINDS].sort(),
    ['ai_asset', 'exposure', 'malicious_package', 'misconfiguration', 'secret'],
  )
  for (const k of FINDING_KINDS) assert.ok(FINDING_KIND_LABELS[k].filter)
})

test('filters accept only known values from the query string', () => {
  assert.equal(findingKindFilter('malicious_package'), 'malicious_package')
  assert.equal(findingKindFilter('vulnerability'), 'all')
  assert.equal(findingKindFilter(['secret']), 'all')
  assert.equal(findingStateFilter('closed'), 'closed')
  assert.equal(findingStateFilter('anything'), 'open')
  assert.equal(findingStateFilter(undefined), 'open')
})

test('tags and urgency', () => {
  assert.equal(findingKindTag('malicious_package'), 'malware')
  assert.equal(findingKindTag('detection'), 'detection')
  assert.ok(isUrgentKind('secret') && isUrgentKind('malicious_package'))
  assert.ok(!isUrgentKind('exposure'))
})

test('a subject names every reference it has', () => {
  assert.equal(
    subjectLabel({ asset: { display_name: 'build-01' }, node: { display_name: 'n1' } }),
    'build-01 · node n1',
  )
  assert.equal(subjectLabel({ identity_ref: 'user:1' }), 'user:1')
  assert.equal(subjectLabel({}), 'no subject')
})
