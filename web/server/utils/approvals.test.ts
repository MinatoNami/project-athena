import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  approvalBlocker,
  autonomyLabel,
  b64urlToBytes,
  bytesToB64url,
  canApprove,
  capDiff,
  creationOptions,
  diffLines,
  parametersWithoutDiff,
  proposalDiffText,
  proposalStateLabel,
  requestOptions,
  serializeAssertion,
  serializeRegistration,
  uuidBytes,
  type Proposal,
} from '../../utils/approvals.ts'

function proposal(overrides: Partial<Proposal> = {}, change: Partial<Proposal['change_record']> = {}): Proposal {
  return {
    id: 'p1',
    source: 'planner',
    patch_workspace_id: null,
    summary: 'noop on asset:fixture',
    rollout_group: null,
    rollout_stage: 'single',
    state: 'ready',
    stale_reason: null,
    requested_by: 'user:requester',
    notified_at: null,
    created_at: '2026-12-21T00:00:00Z',
    autonomy_level: 1,
    change_record: {
      id: 'c1',
      action: 'noop',
      target: 'asset:fixture',
      state: 'proposed',
      finding_id: null,
      dry_run_digest: 'a'.repeat(64),
      requester_id: 'requester',
      ...change,
    },
    ...overrides,
  }
}

test('base64url round-trips bytes without padding', () => {
  const bytes = new Uint8Array([0, 251, 255, 62, 63, 1, 2])
  const encoded = bytesToB64url(bytes)
  assert.equal(encoded.includes('='), false)
  assert.equal(encoded.includes('+') || encoded.includes('/'), false)
  assert.deepEqual(Array.from(b64urlToBytes(encoded)), Array.from(bytes))
  assert.deepEqual(Array.from(b64urlToBytes(bytesToB64url(new ArrayBuffer(0)))), [])
  assert.throws(() => b64urlToBytes('not base64!'))
})

test('a uuid becomes its sixteen bytes', () => {
  assert.deepEqual(Array.from(uuidBytes('00010203-0405-0607-0809-0a0b0c0d0e0f')), [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  ])
  assert.throws(() => uuidBytes('user:1'))
})

test('the signer challenge becomes request options for navigator.credentials.get', () => {
  const challenge = bytesToB64url(new Uint8Array(32).fill(7))
  const options = requestOptions({
    challenge_id: 'x',
    challenge,
    rp_id: 'athena.test',
    allow_credentials: [bytesToB64url(new Uint8Array([1, 2, 3]))],
    user_verification: 'required',
    expires_at: '2026-12-21T00:02:00Z',
  })
  assert.equal(options.rpId, 'athena.test')
  assert.equal(options.userVerification, 'required')
  assert.deepEqual(Array.from(options.challenge), Array.from(new Uint8Array(32).fill(7)))
  assert.deepEqual(Array.from(options.allowCredentials[0].id), [1, 2, 3])
  assert.equal(options.allowCredentials[0].type, 'public-key')
})

test('creation options ask for no attestation and the signer algorithms', () => {
  const options = creationOptions({
    userId: '00010203-0405-0607-0809-0a0b0c0d0e0f',
    userName: 'approver@example.test',
    rpName: 'Athena',
    challenge: new Uint8Array(32),
  })
  assert.equal(options.attestation, 'none')
  assert.deepEqual(options.pubKeyCredParams.map((p) => p.alg), [-8, -7, -257])
  assert.equal(options.user.id.length, 16)
  assert.equal('id' in options.rp, false)
})

test('assertions and registrations serialize to the signer wire format', () => {
  const buffer = (values: number[]) => new Uint8Array(values).buffer
  const assertion = serializeAssertion({
    id: 'cred',
    type: 'public-key',
    response: {
      clientDataJSON: buffer([1]),
      authenticatorData: buffer([2]),
      signature: buffer([3]),
      userHandle: null,
    },
  })
  assert.deepEqual(assertion, {
    id: 'cred',
    type: 'public-key',
    response: { clientDataJSON: 'AQ', authenticatorData: 'Ag', signature: 'Aw' },
  })
  const registration = serializeRegistration({
    id: 'cred',
    type: 'public-key',
    response: { clientDataJSON: buffer([1]), attestationObject: buffer([4]) },
  })
  assert.deepEqual(registration.response, { clientDataJSON: 'AQ', attestationObject: 'BA' })
})

test('a unified diff is classified line by line', () => {
  const lines = diffLines('--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\n same\n')
  assert.deepEqual(
    lines.map((l) => l.kind),
    ['meta', 'meta', 'hunk', 'del', 'add', 'ctx'],
  )
  assert.deepEqual(diffLines(null), [])
  assert.equal(diffLines('+a\n+b\n+c', 2).length, 2)
})

test('only another approver may approve a ready level 1 proposal', () => {
  const approver = { id: 'approver', role: 'approver' }
  assert.equal(canApprove(approver, proposal()), true)
  assert.equal(canApprove({ id: 'admin', role: 'admin' }, proposal()), true)
  assert.equal(canApprove({ id: 'requester', role: 'admin' }, proposal()), false)
  assert.equal(canApprove({ id: 'o', role: 'operator' }, proposal()), false)
  assert.equal(canApprove(null, proposal()), false)
  assert.equal(canApprove(approver, proposal({ autonomy_level: 0 })), false)
  assert.equal(canApprove(approver, proposal({ state: 'stale' })), false)
  assert.equal(canApprove(approver, proposal({}, { state: 'approved' })), false)
  assert.equal(canApprove(approver, proposal({ autonomy: { level: 0, max_concurrent: null, requires_window: false } })), false)
})

test('the blocker explains why approval is unavailable', () => {
  const approver = { id: 'approver', role: 'approver' }
  assert.equal(approvalBlocker(approver, proposal()), null)
  assert.match(approvalBlocker({ id: 'requester', role: 'admin' }, proposal()) ?? '', /someone else/)
  assert.match(approvalBlocker(approver, proposal({ autonomy_level: 0 })) ?? '', /recommend-only/)
  assert.equal(
    approvalBlocker(approver, proposal({ state: 'stale', stale_reason: 'revised' })),
    'revised',
  )
})

test('labels name the proposal state and autonomy level', () => {
  assert.equal(proposalStateLabel(proposal()), 'Ready')
  assert.equal(proposalStateLabel(proposal({}, { state: 'needs_human' })), 'needs human')
  assert.equal(proposalStateLabel(proposal({ state: 'stale' })), 'Stale')
  assert.equal(autonomyLabel(1), 'Level 1 · one-click approval')
  assert.equal(autonomyLabel(0), 'Level 0 · recommend only')
  assert.equal(autonomyLabel(undefined), 'Level 0 · recommend only')
})

test('capDiff leaves a small diff whole', () => {
  const capped = capDiff('diff --git a/x b/x\n+one\n-two\n')
  assert.equal(capped.truncated, false)
  assert.deepEqual(capped.lines.map((l) => l.kind), ['meta', 'add', 'del'])
  assert.equal(capped.shownChars, capped.totalChars)
})

test('capDiff cuts at a line boundary under the character cap', () => {
  const text = Array.from({ length: 50 }, (_, i) => `+line ${i}`).join('\n') + '\n'
  const capped = capDiff(text, 40)
  assert.equal(capped.truncated, true)
  assert.ok(capped.shownChars <= 40)
  assert.equal(capped.totalChars, text.length)
  assert.ok(capped.lines.every((l) => /^\+line \d+$/.test(l.text)))
})

test('capDiff cuts by line count and handles a single huge line', () => {
  const many = capDiff('+a\n'.repeat(10), 1000, 3)
  assert.equal(many.truncated, true)
  assert.equal(many.lines.length, 3)
  const huge = capDiff('+' + 'x'.repeat(100), 10)
  assert.equal(huge.truncated, true)
  assert.equal(huge.lines[0].text.length, 10)
  assert.deepEqual(capDiff(null), { lines: [], truncated: false, shownChars: 0, totalChars: 0 })
})

test('capDiff keeps markup as text', () => {
  const capped = capDiff('+<img src=x onerror=alert(1)>\n')
  assert.equal(capped.lines[0].text, '+<img src=x onerror=alert(1)>')
})

test('the diff comes from the change-record parameters first', () => {
  const p = proposal({ diff: 'stored' }, { parameters: { diff: 'signed', branch: 'b' } })
  assert.equal(proposalDiffText(p), 'signed')
  assert.equal(proposalDiffText(proposal({ diff: 'stored' })), 'stored')
  assert.equal(proposalDiffText(null), '')
  assert.deepEqual(parametersWithoutDiff({ diff: 'd', branch: 'b' }), { branch: 'b' })
  assert.deepEqual(parametersWithoutDiff(undefined), {})
})
