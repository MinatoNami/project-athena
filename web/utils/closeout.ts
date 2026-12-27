export interface CloseoutChain {
  status: 'intact' | 'broken' | 'no_events'
  intact: boolean | null
  checked: number
  first_seq?: number
  last_seq?: number
  broken_at?: number
  reason?: string
  note: string
}

export interface CloseoutEvent {
  seq: number
  at: string
  actor: string
  action: string
  subject: string
  detail: Record<string, unknown>
  hash: string
}

export interface CloseoutActionSource {
  source: string
  available: boolean
  count: number | null
  items: Record<string, unknown>[]
  note: string
}

export interface CloseoutTechnique {
  id: string
  name: string | null
  tactics: string[]
  resolved: boolean
  sources: string[]
  countermeasures: string[]
}

export interface CloseoutCountermeasure {
  id: string
  name: string | null
  for_techniques: string[]
  declared_by: string[]
}

export interface CloseoutFinding {
  id: string
  kind: string
  title: string | null
  severity: string | null
  state: string
  closed: boolean
  time_to_mitigate_days: number | null
  time_to_remediate_days: number | null
}

export interface CloseoutReport {
  schema: string
  generated_at: string
  content_hash: string
  scope: {
    basis: 'incident' | 'finding'
    primary_finding_id: string
    finding_ids: string[]
    missing_related: string[]
    window_start: string
    window_end: string | null
    note: string
  }
  status: { closed: boolean; open_findings: string[] }
  findings: CloseoutFinding[]
  timeline: { events: CloseoutEvent[]; truncated: boolean; chain: CloseoutChain }
  actions: CloseoutActionSource[]
  evidence: {
    items: { id: string; finding_id: string; kind: string; claim: string; source_ref: string | null; observed_at: string }[]
    investigations: { id: string; verdict: string; verdict_confidence: number; model: string; rationale: string | null; created_at: string }[]
    telemetry?: CloseoutTelemetry
  }
  attack: {
    catalogue: { available: boolean; source: string | null; note: string }
    techniques: CloseoutTechnique[]
    countermeasures: CloseoutCountermeasure[]
    note: string
  }
}

export function chainVerdict(chain: CloseoutChain): { state: 'good' | 'bad' | 'unknown'; text: string } {
  if (chain.status === 'intact' && chain.intact === true) {
    return { state: 'good', text: `Audit chain intact over seq ${chain.first_seq}–${chain.last_seq} (${chain.checked} checked)` }
  }
  if (chain.status === 'broken' || chain.intact === false) {
    return { state: 'bad', text: `Audit chain broken at seq ${chain.broken_at ?? '?'}: this timeline cannot be trusted` }
  }
  return { state: 'unknown', text: 'No audit events cover this report, so nothing was verified' }
}

export function techniqueLabel(t: { id: string; name: string | null }): string {
  return t.name ? `${t.id} ${t.name}` : t.id
}

export function actionCount(source: CloseoutActionSource): string {
  if (!source.available) return 'not available'
  return source.count === 0 ? 'none recorded' : String(source.count ?? source.items.length)
}

export function days(value: number | null): string {
  return value === null ? 'not reached' : `${value} d`
}

export function closeoutPath(findingId: string, format: 'json' | 'markdown' = 'json'): string {
  const id = encodeURIComponent(findingId)
  return format === 'markdown' ? `findings/${id}/closeout?format=markdown` : `findings/${id}/closeout`
}

export interface CloseoutTelemetryEvent {
  id: number
  time: string
  source_id: string
  hostname: string | null
  class_uid: number
  product: string
  screen: { flagged: boolean; complete: boolean; rules: string[] }
  referenced_by: string[]
}

export interface CloseoutTelemetry {
  referenced: number
  events: CloseoutTelemetryEvent[]
  missing: { id: number; time: string; referenced_by: string[] }[]
  invalid_refs: number
  truncated: boolean
  note: string
}

export function screenLabel(screen: CloseoutTelemetryEvent['screen']): string {
  if (!screen.complete) return 'screening incomplete'
  if (screen.flagged) return `flagged: ${screen.rules.join(', ') || 'unnamed rule'}`
  return 'screened'
}

export interface ExecutorLine {
  id: string
  kind: 'change' | 'playbook'
  text: string
  verification: string
}

function str(value: unknown): string {
  return typeof value === 'string' || typeof value === 'number' ? String(value) : ''
}

export function executorLines(source: CloseoutActionSource): ExecutorLine[] {
  if (source.source !== 'executor' || !source.available) return []
  return source.items.map((item) => {
    if (item.type === 'playbook_run') {
      const steps = Array.isArray(item.steps) ? (item.steps as Record<string, unknown>[]) : []
      const done = steps.filter((s) => s.outcome === 'success').length
      return {
        id: str(item.id),
        kind: 'playbook',
        text: `Playbook ${str(item.name)} v${str(item.version)}: ${str(item.state)}`,
        verification: `${done} of ${steps.length} steps succeeded`,
      }
    }
    const runs = Array.isArray(item.verification_runs) ? (item.verification_runs as Record<string, unknown>[]) : []
    const rollback = (item.rollback ?? {}) as Record<string, unknown>
    const states = runs.map((r) => str(r.state)).join(', ')
    const rolled = rollback.rolled_back === true ? ', rolled back' : rollback.requested_at ? ', rollback requested' : ''
    return {
      id: str(item.id),
      kind: 'change',
      text: `${str(item.action)} on ${str(item.target)}: ${str(item.state)}${rolled}`,
      verification: states ? `verification ${states}` : 'not verified',
    }
  })
}
