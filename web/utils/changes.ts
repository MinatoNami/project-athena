export type ChangeState =
  | 'proposed'
  | 'approved'
  | 'applying'
  | 'verified'
  | 'rolled_back'
  | 'needs_human'
  | 'failed'
  | 'cancelled'

export type HealthState = 'none' | 'watching' | 'passed' | 'failed' | 'cancelled'

export interface VerificationRun {
  id: string
  change_record_id: string
  finding_id: string
  asset_id: string | null
  scan_kind: string | null
  prior_state: string
  state: 'scanning' | 'resolved' | 'reopened' | 'inconclusive'
  scan_run_id: string | null
  reason: string | null
  deadline_at: string
  created_at: string
  completed_at: string | null
}

export interface ChangeRecord {
  id: string
  action: string
  target: string
  finding_id: string | null
  advisory_revision: number | null
  dry_run_digest: string
  requester_id: string
  state: ChangeState
  claimed_by_grant: string | null
  created_at: string
  updated_at: string
  health_state: HealthState
  window_ends_at: string | null
  rollback_requested_at: string | null
  rollback_requested_by: string | null
  rollback_reason: string | null
  verifications: VerificationRun[]
}

export interface ChangePage {
  change_records: ChangeRecord[]
  total: number
  limit: number
  offset: number
}

export const CHANGE_PAGE_SIZE = 25

export const CHANGE_STATES: ChangeState[] = [
  'proposed',
  'approved',
  'applying',
  'verified',
  'rolled_back',
  'needs_human',
  'failed',
  'cancelled',
]

export function changeStateLabel(state: string): string {
  const label = state.replace(/_/g, ' ')
  return label.charAt(0).toUpperCase() + label.slice(1)
}

export function changesQuery(page: number, state: string, size = CHANGE_PAGE_SIZE) {
  const safePage = Number.isInteger(page) && page > 0 ? page : 0
  const query: Record<string, string | number> = { limit: size, offset: safePage * size }
  if ((CHANGE_STATES as string[]).includes(state)) query.state = state
  return query
}

export function pageCount(total: number, size = CHANGE_PAGE_SIZE): number {
  if (!Number.isFinite(total) || total <= 0) return 1
  return Math.ceil(total / size)
}

function inWindow(record: Pick<ChangeRecord, 'window_ends_at'>, now: number): boolean {
  if (!record.window_ends_at) return false
  const ends = Date.parse(record.window_ends_at)
  return Number.isFinite(ends) && ends > now
}

export function healthWindowLabel(
  record: Pick<ChangeRecord, 'health_state' | 'window_ends_at'>,
  now: number = Date.now(),
): string {
  switch (record.health_state) {
    case 'watching':
      return inWindow(record, now)
        ? `Watching until ${new Date(record.window_ends_at as string).toLocaleString()}`
        : 'Watch ended; awaiting the executor'
    case 'passed':
      return 'Healthy through its window'
    case 'failed':
      return 'Failed its health check'
    case 'cancelled':
      return 'Watch cancelled'
    default:
      return 'No health window'
  }
}

export function verificationLabel(runs: VerificationRun[] | undefined): string {
  const latest = runs?.[runs.length - 1]
  if (!latest) return 'Not verified yet'
  switch (latest.state) {
    case 'scanning':
      return 'Rescanning'
    case 'resolved':
      return 'Resolved by rescan'
    case 'reopened':
      return 'Reopened: still reported'
    default:
      return 'Inconclusive'
  }
}

export function rollbackBlocker(
  me: { role?: unknown } | null | undefined,
  record: Pick<ChangeRecord, 'state' | 'health_state' | 'window_ends_at' | 'rollback_requested_at'>,
  now: number = Date.now(),
): string | null {
  if (!me || (me.role !== 'approver' && me.role !== 'admin')) return 'Only approvers and admins request a rollback.'
  if (record.state !== 'verified') return `Only a verified change rolls back; this one is ${changeStateLabel(record.state).toLowerCase()}.`
  if (record.rollback_requested_at) return 'A rollback is already requested.'
  if (!inWindow(record, now) || (record.health_state !== 'watching' && record.health_state !== 'passed')) {
    return 'The change is outside its rollback window.'
  }
  return null
}

export function rollbackReasonReady(reason: string): boolean {
  const trimmed = reason.trim()
  return trimmed.length > 0 && trimmed.length <= 2000
}
