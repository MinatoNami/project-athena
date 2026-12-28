import { plural } from './days.ts'

/** Three levels people can act on, in place of the five severities and the 0–100 score. */
export type Level = 'serious' | 'moderate' | 'minor' | 'unrated'

export const LEVELS: Level[] = ['serious', 'moderate', 'minor', 'unrated']
export const LEVEL_LABEL: Record<Level, string> = {
  serious: 'Serious', moderate: 'Moderate', minor: 'Minor', unrated: 'Not rated',
}

export function levelOf(severity: string | null | undefined): Level {
  switch (severity?.toLowerCase()) {
    case 'critical': case 'high': return 'serious'
    case 'medium': return 'moderate'
    case 'low': case 'informational': return 'minor'
    default: return 'unrated'
  }
}

export function levelCounts(by: Record<string, number> | null | undefined): Record<Level, number> {
  const out: Record<Level, number> = { serious: 0, moderate: 0, minor: 0, unrated: 0 }
  for (const [severity, n] of Object.entries(by ?? {})) out[levelOf(severity)] += n
  return out
}

export interface Program {
  ecosystem: string
  name: string
  status: 'needs_update' | 'no_fix'
  malicious: boolean
  problems: number
  levels: Record<string, number>
  known_exploited: number
  without_fix: number
  update_to: string | null
  versions: string[]
  devices: number
  /** Container images it was found in. */
  images?: number
}

export interface Software {
  total: number
  counts: Record<'needs_update' | 'no_fix' | 'set_aside' | 'clear' | 'not_checked', number>
  problems: number
  levels: Record<string, number>
  known_exploited: number
  malicious: number
  not_checked: { ecosystem: string; programs: number }[]
  programs: Program[]
  programs_total: number
  /** Problems found and fixed per day, oldest first, ending with the past 24 hours. */
  history?: { found: number[]; fixed: number[] }
}

export type HomeState = 'unknown' | 'unchecked' | 'malware' | 'update' | 'no_fix' | 'clear'

export interface HomeSummary {
  state: HomeState
  tone: 'bad' | 'warn' | 'good' | 'quiet'
  title: string
  detail: string
}

function fetched(sources: any[] | null | undefined, name?: string): boolean {
  return (sources ?? []).some(s => !s.never_succeeded && (!name || s.name === name))
}

function unchecked(n: number): string {
  return n ? ` ${plural(n, 'program has', 'programs have')} not been checked.` : ''
}

/** Home's one sentence. It says "no known problems" only about programs that were checked. */
export function homeSummary(software: Software | null, sources: any[] | null): HomeSummary {
  if (!software) {
    return {
      state: 'unknown', tone: 'warn', title: 'Your results could not be loaded',
      detail: 'Athena did not answer, so this is not an all-clear.',
    }
  }
  const { counts } = software
  if (software.malicious) {
    const n = software.malicious
    return {
      state: 'malware', tone: 'bad',
      title: `${plural(n, 'program is', 'programs are')} known malware`,
      detail: `Remove ${n === 1 ? 'it' : 'them'} first, then change any passwords used on that device.`,
    }
  }
  if (counts.needs_update) {
    const hot = software.known_exploited
    return {
      state: 'update', tone: hot ? 'bad' : 'warn',
      title: `${plural(counts.needs_update, 'program needs', 'programs need')} an update`,
      detail: hot
        ? `Attackers are already using ${hot === 1 ? 'one of the problems' : `${hot} of the problems`}. Start there.`
        : fetched(sources, 'kev')
          ? 'None of the problems is on the public list of ones used in real attacks.'
          : 'Athena could not check whether attackers are using them.',
    }
  }
  if (counts.no_fix) {
    return {
      state: 'no_fix', tone: 'warn',
      title: `${plural(counts.no_fix, 'program has a problem', 'programs have problems')} with no update yet`,
      detail: 'There is nothing to install yet. Athena will say when an update is out.',
    }
  }
  if (!counts.clear) {
    return {
      state: 'unchecked', tone: 'quiet',
      title: 'Nothing has been checked yet',
      detail: software.total
        ? `Athena found ${plural(software.total, 'program')} but has not been able to check any of them.`
        : 'Connect a device to see whether its software is safe.',
    }
  }
  return {
    state: 'clear', tone: counts.not_checked ? 'quiet' : 'good',
    title: `No known problems in ${plural(counts.clear, 'checked program')}`,
    detail: (unchecked(counts.not_checked)
      || ' Athena keeps checking as new problems are published.').trim(),
  }
}

export interface Slice {
  id: string
  label: string
  value: number
  tone: 'bad' | 'warn' | 'good' | 'quiet' | 'unknown'
}

export function softwareSlices(software: Software): Slice[] {
  const c = software.counts
  const slices: Slice[] = [
    { id: 'needs_update', label: 'need an update', value: c.needs_update, tone: 'bad' },
    { id: 'no_fix', label: 'have no update yet', value: c.no_fix, tone: 'warn' },
    { id: 'clear', label: 'no known problems', value: c.clear, tone: 'good' },
    { id: 'set_aside', label: 'set aside', value: c.set_aside, tone: 'quiet' },
    { id: 'not_checked', label: 'not checked', value: c.not_checked, tone: 'unknown' },
  ]
  return slices.filter(s => s.value > 0)
}

const MIN_ARC = 0.02

/** Each slice's start and length as a share of the ring. Tiny slices are widened so they show. */
export function arcs(values: number[]): { start: number; length: number }[] {
  const total = values.reduce((a, b) => a + b, 0)
  if (!total) return []
  const wide = values.map(v => (v ? Math.max(MIN_ARC, v / total) : 0))
  const sum = wide.reduce((a, b) => a + b, 0)
  let start = 0
  return wide.map((w) => {
    const arc = { start, length: w / sum }
    start += arc.length
    return arc
  })
}

const KINDS: Record<string, [string, string]> = {
  brew: ['Homebrew program', 'Update it with Homebrew.'],
  pypi: ['Python package', 'If it came with another tool, such as Apple’s developer tools, update that tool.'],
  npm: ['JavaScript package', 'It is usually updated by the app or project that uses it.'],
  deb: ['system package', 'Use the system’s own software updater.'],
  rpm: ['system package', 'Use the system’s own software updater.'],
  apk: ['system package', 'Use the system’s own software updater.'],
  golang: ['Go module', 'It is built into another program, so update that program.'],
  cargo: ['Rust package', 'It is built into another program, so update that program.'],
}

export function kindLabel(ecosystem: string, n = 1): string {
  const one = KINDS[ecosystem]?.[0] ?? `${ecosystem} package`
  return n === 1 ? one : `${one}s`
}

export function kindAdvice(ecosystem: string): string {
  return KINDS[ecosystem]?.[1] ?? 'Update the app or project that uses it.'
}

export function uncheckedText(software: Software): string {
  const parts = software.not_checked.map(k => `${k.programs.toLocaleString()} ${kindLabel(k.ecosystem, k.programs)}`)
  const shown = parts.slice(0, 3)
  const rest = software.not_checked.slice(3).reduce((a, k) => a + k.programs, 0)
  if (rest) shown.push(`${rest.toLocaleString()} more`)
  return shown.join(', ')
}

type Fixable = Pick<Program, 'malicious' | 'status' | 'update_to' | 'ecosystem'>

export function whatToDo(p: Fixable): string {
  if (p.malicious) return 'Remove it'
  if (p.status === 'no_fix') return 'No update yet'
  if (p.update_to) return `Update to ${p.update_to} or newer`
  return ['deb', 'rpm', 'apk'].includes(p.ecosystem) ? 'Install system updates' : 'Update to the newest version'
}

export function programKey(p: Pick<Program, 'ecosystem' | 'name'>): string {
  return `${p.ecosystem}:${p.name}`
}

/** The list of exactly the problems a program's card counts, in the plain and the technical view. */
export function programProblems(p: Pick<Program, 'ecosystem' | 'name' | 'without_fix'>) {
  return { path: '/findings', query: { program: programKey(p), ...(p.without_fix ? { include: 'no_fix' } : {}) } }
}

/** The program name out of an "ecosystem:name" key. Names may hold colons themselves. */
export function programName(key: string): string {
  return key.slice(key.indexOf(':') + 1)
}

const HARM: [string, number[]][] = [
  ['It contains harmful code', [506, 507, 508, 912]],
  ['Could let someone run their own commands', [77, 78, 88, 94, 95, 96, 74, 502, 913, 915, 1321, 917, 1336]],
  ['Could crash, or let someone run their own code', [119, 120, 121, 122, 125, 129, 131, 190, 191, 415, 416, 787, 788, 843]],
  ['Could let someone read or change files they should not', [22, 23, 24, 36, 59, 61, 73, 377, 379, 426, 427, 434, 552]],
  ['Could load code from somewhere it should not trust', [494, 829, 830, 1357]],
  ['Could let someone read or change its data', [89, 90, 91, 564, 611, 643, 943]],
  ['Could let a web page act in your name or show you false content', [79, 80, 352, 601, 1021]],
  ['Could make it contact places it should not', [441, 918]],
  ['Could let someone in without the right permission', [
    269, 276, 280, 281, 284, 285, 287, 288, 290, 294, 306, 307, 384, 425, 613, 639, 732, 862, 863, 1220]],
  ['Could leak private information', [200, 201, 203, 208, 209, 212, 256, 311, 312, 319, 359, 497, 522, 532, 538, 668, 798]],
  ['Could accept something fake as genuine', [295, 297, 327, 330, 338, 345, 346, 347, 354, 451]],
  ['Could be made to freeze or crash', [
    248, 369, 400, 401, 404, 407, 409, 476, 606, 617, 674, 703, 754, 755, 770, 772, 776, 789, 834, 835, 1284, 1333]],
]

/** What this type of flaw can lead to, from its CWE ids. Null when the type says too little. */
export function harmOf(cwe: readonly string[] | null | undefined): string | null {
  const ids = new Set((cwe ?? []).map(c => Number(/^CWE-(\d+)$/i.exec(c)?.[1])))
  return HARM.find(([, listed]) => listed.some(id => ids.has(id)))?.[0] ?? null
}

export interface Guide {
  steps: string[]
  /** Shown for copying, never run. Null when no single command is right. */
  command: string | null
}

/** Names each tool can only read as a package in its own registry, never as a path, URL or option. */
const REGISTRY_NAME: Record<string, RegExp> = {
  pypi: /^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/i,
  npm: /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/i,
  brew: /^[a-z0-9][a-z0-9._+-]*(?:@[0-9][0-9.]*)?$/,
}
/** pip, npm and brew open a file of this name if there is one. */
const FILE_NAME = /\.(?:whl|zip|tgz|tar|tar\.\w+|tbz2?|txz|tlz|rb|json)$/i

export function isRegistryName(ecosystem: string, name: string): boolean {
  return name.length <= 214 && !!REGISTRY_NAME[ecosystem]?.test(name) && !FILE_NAME.test(name)
}

/** How to make the change by hand. Names come from scanned devices, so odd ones get no command. */
export function updateGuide(p: Program): Guide {
  const command = (text: string) => (isRegistryName(p.ecosystem, p.name) ? text : null)
  if (p.malicious) {
    return { steps: ['Uninstall it.', 'Change any passwords used on that device.', 'Press “Check now” to confirm it is gone.'], command: null }
  }
  if (p.status === 'no_fix') {
    return { steps: ['There is nothing to install yet. If you do not use it, uninstall it.'], command: null }
  }
  const check = 'Then press “Check now” so Athena can confirm it.'
  if (p.images && !p.devices) {
    return { steps: ['It is inside a Docker image, so updating it on your computer will not help.',
      'Download a newer version of that image, or rebuild it if you made it.', check], command: null }
  }
  switch (p.ecosystem) {
    case 'pypi':
      return { steps: [
        'On a Mac, open System Settings, then General, then Software Update. Apple’s developer tools bring their own copy.',
        'If you installed Python yourself, run this in Terminal with that Python:', check,
      ], command: command(`python3 -m pip install --upgrade ${p.name}`) }
    case 'npm':
      return { steps: ['If it came with an app, update that app.', 'If you installed it yourself, run this in Terminal:', check],
        command: command(`npm install -g ${p.name}@latest`) }
    case 'brew':
      return { steps: ['Run this in Terminal:', check], command: command(`brew upgrade ${p.name}`) }
    case 'deb':
      return { steps: ['Run this on the device:', check], command: 'sudo apt update && sudo apt upgrade' }
    case 'rpm':
      return { steps: ['Run this on the device:', check], command: 'sudo dnf upgrade' }
    case 'apk':
      return { steps: ['Run this on the device:', check], command: 'sudo apk upgrade --update-cache' }
    default:
      return { steps: [kindAdvice(p.ecosystem), check], command: null }
  }
}

/** What one update achieves, said before the reader commits to it. */
export function payoff(p: Program): string {
  const all = p.problems
  if (p.malicious) return 'This is malware'
  if (p.status === 'no_fix') return `${plural(all, 'problem')}, no update yet`
  if (p.without_fix >= all) return `Helps with ${plural(all, 'problem')}, but not everywhere`
  return p.without_fix
    ? `Clears ${all - p.without_fix} of ${plural(all, 'problem')}`
    : `Clears ${all === 1 ? 'its only problem' : `all ${all} problems`}`
}

export function latest(times: (string | null | undefined)[]): string | null {
  const known = times.filter((t): t is string => !!t && !Number.isNaN(Date.parse(t)))
  return known.length ? known.reduce((a, b) => (Date.parse(a) > Date.parse(b) ? a : b)) : null
}

const STOPPED_AFTER_HOURS = 3

/** Hours since any list was last tried. They are tried hourly, so a long gap means nothing is running. */
export function hoursSinceChecks(sources: any[] | null | undefined, now = Date.now()): number | null {
  const at = latest((sources ?? []).map(s => s.last_attempt_at))
  if (!at) return null
  const hours = (now - Date.parse(at)) / 3_600_000
  return hours > STOPPED_AFTER_HOURS ? Math.floor(hours) : null
}
