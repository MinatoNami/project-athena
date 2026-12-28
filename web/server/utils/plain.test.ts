import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  arcs, harmOf, homeSummary, hoursSinceChecks, latest, payoff, type Program, updateGuide, kindLabel, levelCounts, levelOf, programKey, programName, programProblems, type Software,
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

function program(over: Partial<Program> = {}): Program {
  return { ecosystem: 'pypi', name: 'pip', status: 'needs_update', malicious: false, problems: 7, levels: {},
    known_exploited: 0, without_fix: 0, update_to: '26.2.0', versions: ['21.2.4'], devices: 1, images: 0, ...over }
}

test('the guide offers a command only when one is right', () => {
  assert.equal(updateGuide(program()).command, 'python3 -m pip install --upgrade pip')
  assert.equal(updateGuide(program({ ecosystem: 'npm', name: '@x/y' })).command, 'npm install -g @x/y@latest')
  assert.equal(updateGuide(program({ status: 'no_fix' })).command, null)
  assert.equal(updateGuide(program({ malicious: true })).command, null)
  assert.equal(updateGuide(program({ devices: 0, images: 2 })).command, null)
  assert.equal(updateGuide(program({ ecosystem: 'golang' })).command, null)
})

test('a program name cannot smuggle anything into the command', () => {
  for (const name of ['a; rm -rf ~', '$(x)', '-r evil', 'a b', 'a\nb', '`x`', "a'b", ''])
    for (const ecosystem of ['pypi', 'npm', 'brew'])
      assert.equal(updateGuide(program({ ecosystem, name })).command, null, name)
})

test('a name the tool would read as a path, URL or file gets no command', () => {
  const refused: Record<string, string[]> = {
    pypi: ['./x', 'dir/x', 'x.whl', 'x-1.0.tar.gz', 'pkg@https', '-e', 'x-', 'a+b'],
    npm: ['user/repo', 'github:user/repo', '@a/b/c', '@a', '@a/../b', 'x.tgz', 'x@1', '../x', '@a/.b', '~x'],
    brew: ['user/tap/x', 'x.rb', './x', 'x@latest', '--cask'],
  }
  for (const [ecosystem, names] of Object.entries(refused))
    for (const name of names) assert.equal(updateGuide(program({ ecosystem, name })).command, null, `${ecosystem} ${name}`)
  const allowed: Record<string, string[]> = {
    pypi: ['zope.interface', 'ruamel.yaml', 'A', 'typing_extensions'],
    npm: ['left-pad', '@types/node', 'JSONStream', 'socket.io'],
    brew: ['openssl@3', 'python@3.13', 'gtk+3', 'x264'],
  }
  for (const [ecosystem, names] of Object.entries(allowed))
    for (const name of names) assert.ok(updateGuide(program({ ecosystem, name })).command?.includes(name), name)
})

test('a card links to every problem it counts, with or without an update', () => {
  assert.deepEqual(programProblems(program()).query, { program: 'pypi:pip' })
  assert.deepEqual(programProblems(program({ without_fix: 1 })).query, { program: 'pypi:pip', include: 'no_fix' })
})

test('the payoff counts only what the update clears', () => {
  assert.equal(payoff(program()), 'Clears all 7 problems')
  assert.equal(payoff(program({ problems: 1 })), 'Clears its only problem')
  assert.equal(payoff(program({ without_fix: 2 })), 'Clears 5 of 7 problems')
  assert.equal(payoff(program({ without_fix: 7 })), 'Helps with 7 problems, but not everywhere')
  assert.equal(payoff(program({ status: 'no_fix', without_fix: 7 })), '7 problems, no update yet')
})

test('checks count as stopped only after a long gap', () => {
  const now = Date.parse('2026-12-28T12:00:00Z')
  const at = (h: number) => [{ last_attempt_at: new Date(now - h * 3_600_000).toISOString() }]
  assert.equal(hoursSinceChecks(at(2), now), null)
  assert.equal(hoursSinceChecks([...at(30), ...at(7.5)], now), 7)
  assert.equal(hoursSinceChecks([], now), null)
  assert.equal(latest([null, 'nonsense']), null)
})
