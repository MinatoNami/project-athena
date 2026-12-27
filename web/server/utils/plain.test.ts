import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  arcs, harmOf, homeSummary, kindLabel, levelCounts, levelOf, programKey, programName, type Software,
  softwareSlices, uncheckedText, whatToDo,
} from '../../utils/plain.ts'

const KEV = [{ name: 'kev', never_succeeded: false }]

function software(counts: Partial<Software['counts']>, over: Partial<Software> = {}): Software {
  const all = { needs_update: 0, no_fix: 0, set_aside: 0, clear: 0, not_checked: 0, ...counts }
  return {
    total: Object.values(all).reduce((a, b) => a + b, 0),
    counts: all, problems: 0, levels: {}, known_exploited: 0, malicious: 0,
    not_checked: [], programs: [], programs_total: 0, ...over,
  }
}

test('severities fold into three levels, and an unknown one is not called minor', () => {
  assert.deepEqual(
    ['critical', 'HIGH', 'medium', 'low', 'informational', null, 'odd'].map(levelOf),
    ['serious', 'serious', 'moderate', 'minor', 'minor', 'unrated', 'unrated'],
  )
  assert.deepEqual(levelCounts({ critical: 1, high: 2, low: 3 }), { serious: 3, moderate: 0, minor: 3, unrated: 0 })
})

test('home says how many programs need an update', () => {
  const s = homeSummary(software({ needs_update: 4, clear: 5, not_checked: 82 }), KEV)
  assert.equal(s.title, '4 programs need an update')
  assert.match(s.detail, /None of the problems is on the public list/)
})

test('home claims nothing about real attacks when that list was never read', () => {
  const s = homeSummary(software({ needs_update: 1 }), [{ name: 'kev', never_succeeded: true }])
  assert.equal(s.title, '1 program needs an update')
  assert.match(s.detail, /could not check whether attackers/)
})

test('malware comes before updates, and real attacks before the reassurance', () => {
  assert.equal(homeSummary(software({ needs_update: 3 }, { malicious: 1 }), KEV).state, 'malware')
  const hot = homeSummary(software({ needs_update: 3 }, { known_exploited: 2 }), KEV)
  assert.equal(hot.tone, 'bad')
  assert.match(hot.detail, /2 of the problems/)
})

test('unchecked software is never reported as safe', () => {
  const none = homeSummary(software({ not_checked: 82 }), KEV)
  assert.equal(none.state, 'unchecked')
  const some = homeSummary(software({ clear: 5, not_checked: 82 }), KEV)
  assert.notEqual(some.tone, 'good')
  assert.equal(some.title, 'No known problems in 5 checked programs')
  assert.equal(some.detail, '82 programs have not been checked.')
  assert.equal(homeSummary(software({ clear: 5 }), KEV).tone, 'good')
  assert.equal(homeSummary(null, KEV).state, 'unknown')
})

test('the ring leaves out empty slices and keeps small ones visible', () => {
  assert.deepEqual(softwareSlices(software({ needs_update: 1, not_checked: 2 })).map(s => s.id), ['needs_update', 'not_checked'])
  const [small, big] = arcs([1, 9999])
  assert.ok(small!.length > 0.015)
  assert.ok(Math.abs(small!.length + big!.length - 1) < 1e-9)
  assert.equal(big!.start, small!.length)
  assert.deepEqual(arcs([0, 0]), [])
})

test('what to do is one short instruction', () => {
  const p = { malicious: false, status: 'needs_update' as const, update_to: '26.1', ecosystem: 'pypi' }
  assert.equal(whatToDo(p), 'Update to 26.1 or newer')
  assert.equal(whatToDo({ ...p, malicious: true }), 'Remove it')
  assert.equal(whatToDo({ ...p, status: 'no_fix' }), 'No update yet')
  assert.equal(whatToDo({ ...p, update_to: null, ecosystem: 'deb' }), 'Install system updates')
})

test('unchecked software is named by kind', () => {
  const s = software({}, { not_checked: [{ ecosystem: 'brew', programs: 82 }, { ecosystem: 'swift', programs: 1 }] })
  assert.equal(uncheckedText(s), '82 Homebrew programs, 1 swift package')
  assert.equal(kindLabel('pypi'), 'Python package')
})

test('a program key keeps names that hold a colon', () => {
  assert.equal(programName(programKey({ ecosystem: 'maven', name: 'org.x:lib' })), 'org.x:lib')
})

test('a flaw type is explained, and an uninformative one is not guessed at', () => {
  assert.equal(harmOf(['CWE-1333']), 'Could be made to freeze or crash')
  assert.equal(harmOf(['CWE-400', 'CWE-78']), 'Could let someone run their own commands')
  assert.equal(harmOf(['CWE-20', 'NVD-CWE-noinfo']), null)
  assert.equal(harmOf(null), null)
})
