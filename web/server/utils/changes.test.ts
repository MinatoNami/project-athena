import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  CHANGE_PAGE_SIZE,
  changeStateLabel,
  changesQuery,
  healthWindowLabel,
  pageCount,
  rollbackBlocker,
  rollbackReasonReady,
  verificationLabel,
  type ChangeRecord,
  type VerificationRun,
} from '../../utils/changes.ts'

const NOW = Date.parse('2026-12-21T12:00:00Z')
const LATER = '2026-12-21T13:00:00Z'
const EARLIER = '2026-12-21T11:00:00Z'

function record(overrides: Partial<ChangeRecord> = {}): ChangeRecord {
  return {
    id: 'c1',
    action: 'forge.open_pull_request',
    target: 'github.com/acme/app',
    finding_id: null,
    advisory_revision: null,
    dry_run_digest: 'a'.repeat(64),
    requester_id: 'u1',
    state: 'verified',
    claimed_by_grant: 'g1',
    created_at: EARLIER,
    updated_at: EARLIER,
    health_state: 'watching',
    window_ends_at: LATER,
    rollback_requested_at: null,
    rollback_requested_by: null,
    rollback_reason: null,
    verifications: [],
    ...overrides,
  }
}

function run(state: VerificationRun['state']): VerificationRun {
  return {
    id: `r-${state}`,
    change_record_id: 'c1',
    finding_id: 'f1',
    asset_id: 'a1',
    scan_kind: 'scan.image',
    prior_state: 'discovered',
    state,
    scan_run_id: null,
    reason: null,
    deadline_at: LATER,
    created_at: EARLIER,
    completed_at: null,
  }
}

const approver = { role: 'approver' }

test('a watched verified change inside its window can be rolled back by an approver or admin', () => {
  assert.equal(rollbackBlocker(approver, record(), NOW), null)
  assert.equal(rollbackBlocker({ role: 'admin' }, record({ health_state: 'passed' }), NOW), null)
})

test('rollback is refused for other roles and nobody', () => {
  assert.match(rollbackBlocker({ role: 'operator' }, record(), NOW) ?? '', /approvers and admins/)
  assert.match(rollbackBlocker({ role: 'viewer' }, record(), NOW) ?? '', /approvers and admins/)
  assert.match(rollbackBlocker(null, record(), NOW) ?? '', /approvers and admins/)
})

test('rollback mirrors the server rules for state, an earlier request and the window', () => {
  assert.match(rollbackBlocker(approver, record({ state: 'applying' }), NOW) ?? '', /this one is applying/)
  assert.match(rollbackBlocker(approver, record({ state: 'rolled_back' }), NOW) ?? '', /rolled back/)
  assert.match(
    rollbackBlocker(approver, record({ rollback_requested_at: EARLIER }), NOW) ?? '',
    /already requested/,
  )
  assert.match(rollbackBlocker(approver, record({ window_ends_at: EARLIER }), NOW) ?? '', /outside/)
  assert.match(rollbackBlocker(approver, record({ window_ends_at: null }), NOW) ?? '', /outside/)
  assert.match(rollbackBlocker(approver, record({ window_ends_at: 'garbage' }), NOW) ?? '', /outside/)
  assert.match(rollbackBlocker(approver, record({ health_state: 'none' }), NOW) ?? '', /outside/)
  assert.match(rollbackBlocker(approver, record({ health_state: 'failed' }), NOW) ?? '', /outside/)
})

test('the health window label describes each watch state', () => {
  assert.match(healthWindowLabel(record(), NOW), /^Watching until /)
  assert.match(healthWindowLabel(record({ window_ends_at: EARLIER }), NOW), /awaiting the executor/)
  assert.equal(healthWindowLabel(record({ health_state: 'passed' }), NOW), 'Healthy through its window')
  assert.equal(healthWindowLabel(record({ health_state: 'failed' }), NOW), 'Failed its health check')
  assert.equal(healthWindowLabel(record({ health_state: 'cancelled' }), NOW), 'Watch cancelled')
  assert.equal(healthWindowLabel(record({ health_state: 'none', window_ends_at: null }), NOW), 'No health window')
})

test('the verification label follows the latest run and never calls an unscanned change clean', () => {
  assert.equal(verificationLabel([]), 'Not verified yet')
  assert.equal(verificationLabel(undefined), 'Not verified yet')
  assert.equal(verificationLabel([run('scanning')]), 'Rescanning')
  assert.equal(verificationLabel([run('reopened'), run('resolved')]), 'Resolved by rescan')
  assert.equal(verificationLabel([run('resolved'), run('reopened')]), 'Reopened: still reported')
  assert.equal(verificationLabel([run('inconclusive')]), 'Inconclusive')
})

test('the list query pages by offset and passes only known states', () => {
  assert.deepEqual(changesQuery(0, ''), { limit: CHANGE_PAGE_SIZE, offset: 0 })
  assert.deepEqual(changesQuery(2, 'verified'), { limit: CHANGE_PAGE_SIZE, offset: 2 * CHANGE_PAGE_SIZE, state: 'verified' })
  assert.deepEqual(changesQuery(-1, 'drop table'), { limit: CHANGE_PAGE_SIZE, offset: 0 })
  assert.deepEqual(changesQuery(1.5, 'needs_human', 10), { limit: 10, offset: 0, state: 'needs_human' })
})

test('page counts never fall below one', () => {
  assert.equal(pageCount(0), 1)
  assert.equal(pageCount(Number.NaN), 1)
  assert.equal(pageCount(CHANGE_PAGE_SIZE), 1)
  assert.equal(pageCount(CHANGE_PAGE_SIZE + 1), 2)
})

test('state labels are readable and reasons are bounded', () => {
  assert.equal(changeStateLabel('needs_human'), 'Needs human')
  assert.equal(changeStateLabel('verified'), 'Verified')
  assert.equal(rollbackReasonReady('   '), false)
  assert.equal(rollbackReasonReady('the canary regressed'), true)
  assert.equal(rollbackReasonReady('x'.repeat(2001)), false)
})
