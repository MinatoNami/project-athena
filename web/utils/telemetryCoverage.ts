export interface TelemetryGap {
  start: string
  end: string | null
}

export interface TelemetrySource {
  source: string
  kind: string
  last_event_at: string | null
  last_ingest_at: string | null
  accepted: number | null
  rejected: number | null
  over_budget: number | null
  gaps: TelemetryGap[]
}

export interface TacticCoverage {
  tactic: string
  techniques_total: number | null
  techniques_covered: number | null
  rules: number | null
}

export type Availability<T> =
  | { state: 'available'; data: T }
  | { state: 'unavailable'; reason: string }

export type Freshness = 'fresh' | 'stale' | 'silent' | 'never'

export const STALE_AFTER_MS = 15 * 60 * 1000

export const ATTACK_TACTICS = [
  'reconnaissance', 'resource-development', 'initial-access', 'execution', 'persistence',
  'privilege-escalation', 'defense-evasion', 'credential-access', 'discovery',
  'lateral-movement', 'collection', 'command-and-control', 'exfiltration', 'impact',
] as const

const UNAVAILABLE_ENDPOINT = 'This server does not provide it yet.'
const UNREADABLE = 'It could not be read just now.'

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function optionalTime(value: unknown): string | null {
  if (typeof value !== 'string' || !value) return null
  return Number.isNaN(Date.parse(value)) ? null : value
}

function optionalCount(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : null
}

function parseGap(raw: unknown): TelemetryGap | null {
  if (!isRecord(raw)) return null
  const start = optionalTime(raw.start)
  if (!start) return null
  return { start, end: optionalTime(raw.end) }
}

export function parseSources(raw: unknown): TelemetrySource[] | null {
  const list = Array.isArray(raw) ? raw : isRecord(raw) && Array.isArray(raw.sources) ? raw.sources : null
  if (!list) return null
  const out: TelemetrySource[] = []
  for (const item of list) {
    if (!isRecord(item) || typeof item.source !== 'string' || !item.source) continue
    out.push({
      source: item.source,
      kind: typeof item.kind === 'string' ? item.kind : '',
      last_event_at: optionalTime(item.last_event_at),
      last_ingest_at: optionalTime(item.last_ingest_at),
      accepted: optionalCount(item.accepted),
      rejected: optionalCount(item.rejected),
      over_budget: optionalCount(item.over_budget),
      gaps: Array.isArray(item.gaps)
        ? item.gaps.map(parseGap).filter((g): g is TelemetryGap => g !== null)
        : [],
    })
  }
  return out.sort((a, b) => a.source.localeCompare(b.source) || a.kind.localeCompare(b.kind))
}

export function parseTactics(raw: unknown): TacticCoverage[] | null {
  const list = Array.isArray(raw) ? raw : isRecord(raw) && Array.isArray(raw.tactics) ? raw.tactics : null
  if (!list) return null
  return list
    .filter((t): t is Record<string, unknown> => isRecord(t) && typeof t.tactic === 'string')
    .map(t => ({
      tactic: String(t.tactic),
      techniques_total: optionalCount(t.techniques_total),
      techniques_covered: optionalCount(t.techniques_covered),
      rules: optionalCount(t.rules),
    }))
}

export function sourceFreshness(s: TelemetrySource, now: number, staleAfterMs = STALE_AFTER_MS): Freshness {
  if (!s.last_event_at && !s.last_ingest_at) return 'never'
  if (s.gaps.some(g => g.end === null)) return 'silent'
  const latest = Math.max(
    s.last_event_at ? Date.parse(s.last_event_at) : 0,
    s.last_ingest_at ? Date.parse(s.last_ingest_at) : 0,
  )
  return now - latest > staleAfterMs ? 'stale' : 'fresh'
}

export const FRESHNESS_LABEL: Record<Freshness, string> = {
  fresh: 'receiving',
  stale: 'quiet, past its window',
  silent: 'in a gap now',
  never: 'never received, not clean',
}

export function gapSummary(gaps: TelemetryGap[], now: number): { count: number; open: boolean; totalMs: number } {
  let totalMs = 0
  for (const g of gaps) {
    const end = g.end ? Date.parse(g.end) : now
    totalMs += Math.max(0, end - Date.parse(g.start))
  }
  return { count: gaps.length, open: gaps.some(g => g.end === null), totalMs }
}

export function formatDuration(ms: number): string {
  const minutes = Math.round(ms / 60000)
  if (minutes < 90) return `${minutes}m`
  const hours = Math.round(minutes / 60)
  if (hours < 48) return `${hours}h`
  return `${Math.round(hours / 24)}d`
}

export interface TacticRow {
  tactic: string
  covered: number | null
  total: number | null
  ratio: number | null
  label: string
}

export function tacticRows(tactics: TacticCoverage[]): TacticRow[] {
  const byName = new Map(tactics.map(t => [t.tactic, t]))
  const names = [...ATTACK_TACTICS, ...[...byName.keys()].filter(n => !(ATTACK_TACTICS as readonly string[]).includes(n)).sort()]
  return names.map((tactic) => {
    const t = byName.get(tactic)
    const covered = t?.techniques_covered ?? null
    const total = t?.techniques_total ?? null
    if (covered === null || total === null || total === 0) {
      return { tactic, covered, total, ratio: null, label: 'not observed' }
    }
    return { tactic, covered, total, ratio: covered / total, label: `${covered} of ${total} techniques` }
  })
}

export function statusOf(error: unknown): number | null {
  if (!isRecord(error)) return null
  const code = error.statusCode ?? error.status ?? (isRecord(error.response) ? error.response.status : undefined)
  return typeof code === 'number' ? code : null
}

export async function loadOptional<T>(
  fetcher: () => Promise<unknown>,
  parse: (raw: unknown) => T | null,
): Promise<Availability<T>> {
  try {
    const parsed = parse(await fetcher())
    return parsed === null
      ? { state: 'unavailable', reason: 'The response was not in a shape this page understands.' }
      : { state: 'available', data: parsed }
  } catch (error) {
    const code = statusOf(error)
    return { state: 'unavailable', reason: code === 404 || code === 501 ? UNAVAILABLE_ENDPOINT : UNREADABLE }
  }
}
