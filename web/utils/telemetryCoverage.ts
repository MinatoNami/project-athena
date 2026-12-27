export type GapReason = 'unobserved' | 'silence' | 'over_budget' | 'expired' | 'unknown'

export const GAP_REASONS: readonly GapReason[] = ['unobserved', 'silence', 'over_budget', 'expired', 'unknown']

export const GAP_REASON_LABEL: Record<GapReason, string> = {
  unobserved: 'never observed',
  silence: 'source silent',
  over_budget: 'over budget, dropped',
  expired: 'past retention',
  unknown: 'reason not given',
}

export interface TelemetryGap {
  start: string
  end: string | null
  reason: GapReason
}

export type SourceState = 'fresh' | 'stale' | 'never'

export interface TelemetrySource {
  source: string
  kind: string
  last_event_at: string | null
  last_ingest_at: string | null
  accepted: number | null
  rejected: number | null
  over_budget: number | null
  gaps: TelemetryGap[]
  state: SourceState | null
  asset_id: string | null
  complete: boolean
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
  const reason = (GAP_REASONS as readonly unknown[]).includes(raw.reason) && raw.reason !== 'unknown'
    ? raw.reason as GapReason
    : 'unknown'
  return { start, end: optionalTime(raw.end), reason }
}

function parseState(value: unknown): SourceState | null {
  return value === 'fresh' || value === 'stale' || value === 'never' ? value : null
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
      state: parseState(item.state),
      asset_id: typeof item.asset_id === 'string' && item.asset_id ? item.asset_id : null,
      complete: item.complete === true,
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
  if (s.state === 'never' || (!s.last_event_at && !s.last_ingest_at)) return 'never'
  if (s.gaps.some(g => g.end === null)) return 'silent'
  if (s.state === 'stale') return 'stale'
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

export interface GapSummary {
  count: number
  open: boolean
  totalMs: number
  reasons: { reason: GapReason; label: string; count: number }[]
}

export function gapSummary(gaps: TelemetryGap[], now: number): GapSummary {
  let totalMs = 0
  const byReason = new Map<GapReason, number>()
  for (const g of gaps) {
    const end = g.end ? Date.parse(g.end) : now
    totalMs += Math.max(0, end - Date.parse(g.start))
    byReason.set(g.reason, (byReason.get(g.reason) ?? 0) + 1)
  }
  const reasons = GAP_REASONS
    .filter(r => byReason.has(r))
    .map(reason => ({ reason, label: GAP_REASON_LABEL[reason], count: byReason.get(reason)! }))
  return { count: gaps.length, open: gaps.some(g => g.end === null), totalMs, reasons }
}

export function completeness(s: TelemetrySource): { complete: boolean; label: string } {
  if (s.complete && s.state === 'fresh' && !s.gaps.length) return { complete: true, label: 'complete' }
  if (s.state === null) return { complete: false, label: 'incomplete: state not reported' }
  if (s.state !== 'fresh') return { complete: false, label: `incomplete: ${FRESHNESS_LABEL[s.state]}` }
  if (s.gaps.length) return { complete: false, label: 'incomplete: gaps in the window' }
  return { complete: false, label: 'incomplete' }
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
