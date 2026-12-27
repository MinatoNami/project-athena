export const NODE_STATUSES = ['reporting', 'late', 'offline', 'never_reported', 'revoked'] as const
export type NodeStatus = (typeof NODE_STATUSES)[number]

const STATUS_LABELS: Record<NodeStatus, string> = {
  reporting: 'reporting',
  late: 'late',
  offline: 'offline',
  never_reported: 'never reported',
  revoked: 'revoked',
}

export function isNodeStatus(value: unknown): value is NodeStatus {
  return typeof value === 'string' && (NODE_STATUSES as readonly string[]).includes(value)
}

export function statusLabel(status: unknown): string {
  return isNodeStatus(status) ? STATUS_LABELS[status] : 'unknown'
}

const DEVICE_STATUS: Record<NodeStatus, string> = {
  reporting: 'Connected',
  late: 'Late to check in',
  offline: 'Not responding',
  never_reported: 'Never checked in',
  revoked: 'Removed',
}

export function deviceStatus(status: unknown): string {
  return isNodeStatus(status) ? DEVICE_STATUS[status] : 'Unknown'
}

export type Tone = 'good' | 'warn' | 'bad' | null

export function statusTone(status: unknown): Tone {
  switch (status) {
    case 'reporting': return 'good'
    case 'late': return 'warn'
    case 'offline':
    case 'never_reported': return 'bad'
    default: return null
  }
}

export interface FleetSummary {
  reporting: number
  late: number
  offline: number
  never_reported: number
  revoked: number
  total: number
  enrolled: number
}

function count(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? Math.floor(value) : 0
}

export function parseSummary(raw: unknown): FleetSummary | null {
  if (!raw || typeof raw !== 'object') return null
  const r = raw as Record<string, unknown>
  return {
    reporting: count(r.reporting),
    late: count(r.late),
    offline: count(r.offline),
    never_reported: count(r.never_reported),
    revoked: count(r.revoked),
    total: count(r.total),
    enrolled: count(r.enrolled),
  }
}

/** Nodes that are not revoked yet are silent long enough that their data is not being refreshed. */
export function silentNodeCount(summary: FleetSummary | null): number {
  return summary ? summary.offline + summary.never_reported : 0
}

export interface Degradation {
  count: number
  text: string
  to: string
}

export function degradation(summary: FleetSummary | null): Degradation | null {
  if (!summary) return null
  const { offline, never_reported: never } = summary
  if (offline + never === 0) return null
  const parts: string[] = []
  if (offline) parts.push(`${offline} ${offline === 1 ? 'device' : 'devices'} offline`)
  if (never) parts.push(`${never} ${never === 1 ? 'device has' : 'devices have'} never reported`)
  const total = offline + never
  const [its, it] = total === 1 ? ['its', 'it'] : ['their', 'them']
  const inventory = offline && never ? 'out of date or missing' : offline ? 'out of date' : 'missing'
  return {
    count: total,
    text: `${parts.join(' and ')}: ${its} software list is ${inventory}, so new problems on ${it} will not show up.`,
    to: offline ? '/nodes?status=offline' : '/nodes?status=never_reported',
  }
}

export interface FleetFilters {
  status: NodeStatus | ''
  platform: string
  q: string
}

function single(value: unknown): string {
  const v = Array.isArray(value) ? value[0] : value
  return typeof v === 'string' ? v : ''
}

export function parseFleetQuery(query: Record<string, unknown>): FleetFilters {
  const status = single(query.status)
  return {
    status: isNodeStatus(status) ? status : '',
    platform: single(query.platform).trim().slice(0, 64),
    q: single(query.q).trim().slice(0, 255),
  }
}

/** The same filters as route query values: empty ones are left out so the URL stays short. */
export function fleetRouteQuery(filters: FleetFilters): Record<string, string> {
  const out: Record<string, string> = {}
  if (filters.status) out.status = filters.status
  if (filters.platform.trim()) out.platform = filters.platform.trim()
  if (filters.q.trim()) out.q = filters.q.trim()
  return out
}

export function fleetApiPath(filters: FleetFilters): string {
  const qs = new URLSearchParams(fleetRouteQuery(filters)).toString()
  return qs ? `nodes?${qs}` : 'nodes'
}

export interface NodeCollection {
  fresh: number
  expected: number
  failing: string[]
  partial: string[]
  stale: string[]
  not_observed: string[]
  collectors: Record<string, { state: string; completed_at: string | null; error: string | null }>
}

export function collectorsLabel(collection: NodeCollection | null | undefined): string {
  if (!collection) return '—'
  return `${collection.fresh} of ${collection.expected}`
}

export function collectorsTone(collection: NodeCollection | null | undefined): Tone {
  if (!collection || collection.expected === 0) return null
  if (collection.failing.length) return 'bad'
  if (collection.fresh < collection.expected) return 'warn'
  return 'good'
}

/** Names of collectors that need attention, worst first, for the hover text and the row. */
export function collectorProblems(collection: NodeCollection | null | undefined): string[] {
  if (!collection) return []
  return [
    ...collection.failing.map(c => `${c} failed`),
    ...collection.partial.map(c => `${c} partial`),
    ...collection.stale.map(c => `${c} stale`),
    ...collection.not_observed.map(c => `${c} not observed yet`),
  ]
}

const COLLECTOR_STATE_LABELS: Record<string, string> = {
  fresh: 'fresh',
  stale: 'stale',
  failed: 'failed',
  partial: 'partial',
  not_observed: 'not observed yet',
  not_requested: 'not requested',
}

export function collectorStateLabel(state: unknown): string {
  return (typeof state === 'string' && COLLECTOR_STATE_LABELS[state]) || 'unknown'
}

export function collectorStateTone(state: unknown): Tone {
  switch (state) {
    case 'fresh': return 'good'
    case 'stale':
    case 'partial':
    case 'not_observed': return 'warn'
    case 'failed': return 'bad'
    default: return null
  }
}

export interface CollectorRow {
  capability: string
  state: string
  completed_at: string | null
  error: string | null
}

const STATE_ORDER = ['failed', 'partial', 'stale', 'not_observed', 'fresh', 'not_requested']

export function collectorRows(collection: NodeCollection | null | undefined): CollectorRow[] {
  if (!collection?.collectors) return []
  return Object.entries(collection.collectors)
    .map(([capability, c]) => ({
      capability,
      state: c.state,
      completed_at: c.completed_at ?? null,
      error: c.error ?? null,
    }))
    .sort((a, b) => {
      const d = rank(a.state) - rank(b.state)
      return d || a.capability.localeCompare(b.capability)
    })
}

function rank(state: string): number {
  const i = STATE_ORDER.indexOf(state)
  return i === -1 ? STATE_ORDER.length : i
}

const TASK_STATE_LABELS: Record<string, string> = {
  queued: 'queued',
  dispatched: 'sent to node',
  succeeded: 'succeeded',
  failed: 'failed',
  expired: 'expired unanswered',
}

export function taskStateLabel(state: unknown): string {
  return (typeof state === 'string' && TASK_STATE_LABELS[state]) || 'unknown'
}

export function taskStateTone(state: unknown): Tone {
  switch (state) {
    case 'succeeded': return 'good'
    case 'queued':
    case 'dispatched': return null
    case 'expired': return 'warn'
    case 'failed': return 'bad'
    default: return null
  }
}

const BANDS = ['critical', 'high', 'medium', 'low', 'informational']

export function findingBands(open: unknown): { severity: string; count: number }[] {
  if (!open || typeof open !== 'object') return []
  const r = open as Record<string, unknown>
  const known = BANDS.filter(b => count(r[b]) > 0).map(b => ({ severity: b, count: count(r[b]) }))
  const others = Object.keys(r)
    .filter(k => !BANDS.includes(k) && count(r[k]) > 0)
    .sort()
    .map(k => ({ severity: 'unknown', count: count(r[k]) }))
  return [...known, ...others]
}

/** What an empty findings cell means: nothing found, or nothing looked at. */
export function noFindingsText(node: { status?: unknown; collection?: NodeCollection | null }): string {
  const packages = node.collection?.collectors?.list_packages?.state
  const read = packages === 'fresh' || packages === 'stale' || packages === 'partial'
  return node.status !== 'never_reported' && read ? 'none found' : 'not checked'
}

export function canOperateNodes(me: { role?: unknown } | null | undefined): boolean {
  return me?.role === 'operator' || me?.role === 'admin'
}

export function canAdministerNodes(me: { role?: unknown } | null | undefined): boolean {
  return me?.role === 'admin'
}

/** Typed confirmation for revoke: the exact display name, surrounding spaces ignored. */
export function revokeConfirmed(typed: string, displayName: string): boolean {
  return displayName.length > 0 && typed.trim() === displayName.trim()
}

export const ENROL_TIERS = ['production', 'staging', 'development', 'personal', 'unknown'] as const

export interface Countdown {
  seconds: number
  label: string
  expired: boolean
}

export function countdown(expiresAt: string | null | undefined, now: number): Countdown {
  const end = expiresAt ? new Date(expiresAt).getTime() : NaN
  if (Number.isNaN(end)) return { seconds: 0, label: '0:00', expired: true }
  const seconds = Math.max(0, Math.ceil((end - now) / 1000))
  const m = Math.floor(seconds / 60)
  const s = seconds % 60
  return { seconds, label: `${m}:${String(s).padStart(2, '0')}`, expired: seconds === 0 }
}

/**
 * The URL agents use to reach core: NUXT_NODE_CORE_URL only. The dashboard's own origin is
 * not a safe guess, because the BFF serves /api/* rather than core's /api/v1/*, so an agent
 * pointed at it fails to enrol unless a gateway routes the agent paths (FLEET_VIEW_PLAN F7).
 * Returns '' for anything that is not a plain http(s) origin, so the dialog shows a placeholder.
 */
export function nodeCoreUrl(configured: string | null | undefined): string {
  const v = (configured ?? '').trim()
  if (!/^https?:\/\/[^\s'"]+$/i.test(v)) return ''
  try {
    const url = new URL(v)
    if (url.pathname !== '/' || url.search || url.hash || url.username || url.password) return ''
    return url.origin
  } catch {
    return ''
  }
}

function shellQuote(value: string): string {
  return /^[A-Za-z0-9_\-.:/=@%+]+$/.test(value) ? value : `'${value.replace(/'/g, `'\\''`)}'`
}

/** `binary` is the release file a Mac needs; its signed bundle is the same name plus `.sigstore.json`. */
export const INSTALL_SYSTEMS = [
  { key: 'linux', label: 'Linux', binary: null },
  { key: 'macos-arm64', label: 'macOS (Apple silicon)', binary: 'athena-node-darwin-arm64' },
  { key: 'macos-amd64', label: 'macOS (Intel)', binary: 'athena-node-darwin-amd64' },
] as const

export type InstallSystem = (typeof INSTALL_SYSTEMS)[number]['key']

export function installCommand(system: InstallSystem, coreUrl: string, token: string): string {
  const enrol = `--core ${shellQuote(coreUrl || '<core-url>')} --token ${shellQuote(token)}`
  const binary = INSTALL_SYSTEMS.find(s => s.key === system)?.binary
  return binary
    ? `sudo deploy/node/install-node-macos.sh ${enrol} --binary ./${binary}`
    : `sudo ./install-node.sh ${enrol}`
}

export interface EnrolTokenStatus {
  id: string
  expires_at: string
  consumed_at: string | null
  consumed_by_node: { id: string; display_name: string } | null
}

/** The node that the token on screen enrolled. A status for any other token says nothing. */
export function enrolledNode(
  tokenId: string | null,
  status: EnrolTokenStatus | null | undefined,
): { id: string; display_name: string } | null {
  if (!tokenId || status?.id !== tokenId) return null
  return status.consumed_by_node
}

export function relativeAge(at: string | null | undefined, now: number): string {
  if (!at) return 'never'
  const seconds = (now - new Date(at).getTime()) / 1000
  if (Number.isNaN(seconds)) return 'unknown'
  if (seconds < 90) return 'just now'
  if (seconds < 5400) return `${Math.round(seconds / 60)}m ago`
  if (seconds < 172800) return `${Math.round(seconds / 3600)}h ago`
  return `${Math.round(seconds / 86400)}d ago`
}
