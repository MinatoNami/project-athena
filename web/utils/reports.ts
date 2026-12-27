export type ReportStage = 'early_warning' | 'notification' | 'final_report'
export type ReportState = 'draft' | 'ready' | 'submitted'

export interface RegulatoryReport {
  id: string
  stage: ReportStage
  stage_name: string
  due_at: string | null
  due_basis: string
  overdue: boolean
  state: ReportState
  draft: string
  drafted_by: string
  drafted_at: string
  ready_by: string | null
  ready_at: string | null
  submitted_by: string | null
  submitted_at: string | null
  submission_reference: string | null
  submission_recorded_at: string | null
}

export interface RegulatoryEvent {
  id: string
  regime: 'cra' | 'nis2'
  regime_name: string
  trigger: string
  product_key: string | null
  finding_id: string | null
  title: string
  summary: string
  aware_at: string
  corrective_measure_at: string | null
  destination: string
  created_by: string
  created_at: string
  reports: RegulatoryReport[]
}

export interface RegimeConfig {
  regime: 'cra' | 'nis2'
  name: string
  enabled: boolean
  destination: string
  triggers: { trigger: string; name: string }[]
  products?: { key: string; name: string }[]
}

export interface ReportingConfig {
  disclaimer: string
  reminder_hours: number[]
  regimes: RegimeConfig[]
}

export const CSAF_VERSIONS = ['2.0', '2.1'] as const
export type CsafVersion = (typeof CSAF_VERSIONS)[number]

export function canDraftReports(role: unknown): boolean {
  return role === 'operator' || role === 'admin'
}

export function canRecordReportSubmission(role: unknown): boolean {
  return role === 'approver' || role === 'admin'
}

export function reportStateLabel(state: ReportState): string {
  if (state === 'draft') return 'Draft'
  if (state === 'ready') return 'Ready for a person to submit'
  return 'Submitted by a person'
}

function span(ms: number): string {
  const hours = Math.round(Math.abs(ms) / 3_600_000)
  if (hours < 1) return 'under an hour'
  if (hours < 48) return `${hours} h`
  return `${Math.round(hours / 24)} days`
}

export function reportDueText(report: Pick<RegulatoryReport, 'due_at' | 'state' | 'due_basis'>, now: Date): string {
  if (!report.due_at) return `Not yet running: ${report.due_basis}`
  const due = new Date(report.due_at)
  if (Number.isNaN(due.getTime())) return 'Unknown'
  if (report.state === 'submitted') return `Was due ${due.toISOString().slice(0, 16).replace('T', ' ')} UTC`
  const ms = due.getTime() - now.getTime()
  return ms >= 0 ? `Due in ${span(ms)}` : `Overdue by ${span(ms)}`
}

export function csafVexPath(version: CsafVersion, assetId?: string | null): string {
  const params = new URLSearchParams()
  if (version !== '2.0') params.set('csaf_version', version)
  if (assetId) params.set('asset_id', assetId)
  const query = params.toString()
  return `export/csaf-vex${query ? `?${query}` : ''}`
}

export function enabledReportingRegimes(config: ReportingConfig | null | undefined): RegimeConfig[] {
  return (config?.regimes ?? []).filter((r) => r.enabled)
}
