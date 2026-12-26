export interface SignerChallenge {
  challenge_id: string
  challenge: string
  rp_id: string
  allow_credentials: string[]
  user_verification: 'required' | 'preferred'
  expires_at: string
}

export interface ChangeSummary {
  id: string
  action: string
  target: string
  state: string
  finding_id: string | null
  dry_run_digest: string
  requester_id?: string
  parameters?: Record<string, unknown>
  advisory_revision?: number | null
  dry_run_output?: unknown
}

export interface Proposal {
  id: string
  source: 'planner' | 'patch_workspace'
  patch_workspace_id: string | null
  summary: string
  rollout_group: string | null
  rollout_stage: 'single' | 'canary' | 'fleet'
  state: 'ready' | 'stale' | 'withdrawn'
  stale_reason: string | null
  requested_by: string
  notified_at: string | null
  created_at: string
  autonomy_level?: number
  autonomy?: { level: number; max_concurrent: number | null; requires_window: boolean }
  change_record: ChangeSummary
  evidence?: Record<string, unknown>[]
  diff?: string | null
}

export type DiffKind = 'add' | 'del' | 'hunk' | 'meta' | 'ctx'

export interface DiffLine {
  kind: DiffKind
  text: string
}

export function bytesToB64url(bytes: ArrayBuffer | Uint8Array): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  let binary = ''
  for (const byte of view) binary += String.fromCharCode(byte)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function b64urlToBytes(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) throw new Error('not base64url')
  const padded = value.replace(/-/g, '+').replace(/_/g, '/')
  const binary = atob(padded + '='.repeat((4 - (padded.length % 4)) % 4))
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i)
  return out
}

export function uuidBytes(id: string): Uint8Array {
  const hex = id.replace(/-/g, '')
  if (!/^[0-9a-fA-F]{32}$/.test(hex)) throw new Error('not a uuid')
  const out = new Uint8Array(16)
  for (let i = 0; i < 16; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  return out
}

export function requestOptions(challenge: SignerChallenge) {
  return {
    challenge: b64urlToBytes(challenge.challenge),
    rpId: challenge.rp_id,
    allowCredentials: challenge.allow_credentials.map((id) => ({
      type: 'public-key' as const,
      id: b64urlToBytes(id),
    })),
    userVerification: challenge.user_verification,
    timeout: 120000,
  }
}

export const COSE_ALGORITHMS = [-8, -7, -257] as const

export function creationOptions(input: {
  userId: string
  userName: string
  rpName: string
  challenge: Uint8Array
}) {
  return {
    challenge: input.challenge,
    rp: { name: input.rpName },
    user: { id: uuidBytes(input.userId), name: input.userName, displayName: input.userName },
    pubKeyCredParams: COSE_ALGORITHMS.map((alg) => ({ type: 'public-key' as const, alg })),
    attestation: 'none' as const,
    authenticatorSelection: { userVerification: 'required' as const, residentKey: 'discouraged' as const },
    timeout: 120000,
  }
}

interface AssertionLike {
  id: string
  type: string
  response: {
    clientDataJSON: ArrayBuffer
    authenticatorData: ArrayBuffer
    signature: ArrayBuffer
    userHandle?: ArrayBuffer | null
  }
}

interface AttestationLike {
  id: string
  type: string
  response: { clientDataJSON: ArrayBuffer; attestationObject: ArrayBuffer }
}

export function serializeAssertion(credential: AssertionLike) {
  const response: Record<string, string> = {
    clientDataJSON: bytesToB64url(credential.response.clientDataJSON),
    authenticatorData: bytesToB64url(credential.response.authenticatorData),
    signature: bytesToB64url(credential.response.signature),
  }
  if (credential.response.userHandle) {
    response.userHandle = bytesToB64url(credential.response.userHandle)
  }
  return { id: credential.id, type: credential.type, response }
}

export function serializeRegistration(credential: AttestationLike) {
  return {
    id: credential.id,
    type: credential.type,
    response: {
      clientDataJSON: bytesToB64url(credential.response.clientDataJSON),
      attestationObject: bytesToB64url(credential.response.attestationObject),
    },
  }
}

export function diffLines(diff: string | null | undefined, limit = 4000): DiffLine[] {
  if (!diff) return []
  const lines = diff.replace(/\r\n/g, '\n').split('\n')
  if (lines.length && lines[lines.length - 1] === '') lines.pop()
  return lines.slice(0, limit).map((text) => {
    if (text.startsWith('+++') || text.startsWith('---') || text.startsWith('diff ') || text.startsWith('index ')) {
      return { kind: 'meta', text }
    }
    if (text.startsWith('@@')) return { kind: 'hunk', text }
    if (text.startsWith('+')) return { kind: 'add', text }
    if (text.startsWith('-')) return { kind: 'del', text }
    return { kind: 'ctx', text }
  })
}

export const DIFF_CHAR_CAP = 200_000
export const DIFF_LINE_CAP = 4000

export interface CappedDiff {
  lines: DiffLine[]
  truncated: boolean
  shownChars: number
  totalChars: number
}

export function proposalDiffText(proposal: Pick<Proposal, 'change_record' | 'diff'> | null | undefined): string {
  if (!proposal) return ''
  const fromParameters = proposal.change_record?.parameters?.diff
  if (typeof fromParameters === 'string' && fromParameters) return fromParameters
  return typeof proposal.diff === 'string' ? proposal.diff : ''
}

export function capDiff(
  diff: string | null | undefined,
  maxChars = DIFF_CHAR_CAP,
  maxLines = DIFF_LINE_CAP,
): CappedDiff {
  const text = typeof diff === 'string' ? diff : ''
  let shown = text
  let truncated = false
  if (shown.length > maxChars) {
    const cut = shown.lastIndexOf('\n', maxChars)
    shown = shown.slice(0, cut > 0 ? cut + 1 : maxChars)
    truncated = true
  }
  const all = diffLines(shown, Number.MAX_SAFE_INTEGER)
  if (all.length > maxLines) truncated = true
  const lines = all.slice(0, maxLines)
  const shownChars = truncated ? lines.reduce((sum, line) => sum + line.text.length + 1, 0) : text.length
  return { lines, truncated, shownChars: Math.min(shownChars, text.length), totalChars: text.length }
}

export function parametersWithoutDiff(parameters: Record<string, unknown> | undefined): Record<string, unknown> {
  if (!parameters) return {}
  const { diff: _diff, ...rest } = parameters
  return rest
}

export function canApprove(me: { id?: string; role?: unknown } | null | undefined, proposal: Proposal): boolean {
  if (!me || (me.role !== 'approver' && me.role !== 'admin')) return false
  if (proposal.change_record.requester_id && proposal.change_record.requester_id === me.id) return false
  const level = proposal.autonomy?.level ?? proposal.autonomy_level ?? 0
  return proposal.state === 'ready' && level >= 1 && proposal.change_record.state === 'proposed'
}

export function approvalBlocker(
  me: { id?: string; role?: unknown } | null | undefined,
  proposal: Proposal,
): string | null {
  if (!me || (me.role !== 'approver' && me.role !== 'admin')) return 'Only approvers and admins approve changes.'
  if (proposal.change_record.requester_id && proposal.change_record.requester_id === me.id) {
    return 'You requested this change, so someone else must approve it.'
  }
  if (proposal.state === 'stale') return proposal.stale_reason || 'The finding or advisory changed since the dry run.'
  if (proposal.state === 'withdrawn') return 'The proposal was withdrawn.'
  if (proposal.change_record.state !== 'proposed') return `The change is ${proposal.change_record.state}.`
  const level = proposal.autonomy?.level ?? proposal.autonomy_level ?? 0
  if (level < 1) return 'This action class is recommend-only (level 0). A person applies it by hand.'
  return null
}

const STATE_LABELS: Record<string, string> = {
  ready: 'Ready',
  stale: 'Stale',
  withdrawn: 'Withdrawn',
}

export function proposalStateLabel(proposal: Pick<Proposal, 'state' | 'change_record'>): string {
  if (proposal.state === 'ready' && proposal.change_record.state !== 'proposed') {
    return proposal.change_record.state.replace(/_/g, ' ')
  }
  return STATE_LABELS[proposal.state] ?? proposal.state
}

export function autonomyLabel(level: number | undefined): string {
  if (level === 1) return 'Level 1 · one-click approval'
  return 'Level 0 · recommend only'
}

export function webauthnAvailable(): boolean {
  return typeof window !== 'undefined' && typeof window.PublicKeyCredential !== 'undefined' && !!navigator.credentials
}
