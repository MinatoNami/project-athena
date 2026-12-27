import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  HOST_TAB_IDS,
  changeLabel,
  changedFields,
  collectionState,
  fileMode,
  hostTab,
  hostTabPath,
  pageLabel,
  reviewTickets,
  reviewedState,
  shortHash,
} from '../../utils/hostState.ts'

test('a review ticket stops being live once another review starts or the review is cancelled', () => {
  const tickets = reviewTickets()
  const a = tickets.issue()
  assert.equal(tickets.live(a), true)
  const b = tickets.issue()
  assert.equal(tickets.live(a), false)
  assert.equal(tickets.live(b), true)
  tickets.issue()
  assert.equal(tickets.live(b), false)
})

test('every host tab maps to an API view', () => {
  assert.deepEqual([...HOST_TAB_IDS], ['processes', 'services', 'files', 'binaries', 'auth'])
  assert.equal(hostTabPath('auth'), 'auth-events')
  assert.equal(hostTabPath('files'), 'files')
})

test('the tab from the query string falls back to processes', () => {
  assert.equal(hostTab('binaries'), 'binaries')
  assert.equal(hostTab('<script>'), 'processes')
  assert.equal(hostTab(['files']), 'processes')
  assert.equal(hostTab(undefined), 'processes')
})

test('file modes are shown in octal and unknown modes are not zero', () => {
  assert.equal(fileMode(0o644), '0644')
  assert.equal(fileMode(0o4755), '4755')
  assert.equal(fileMode(0), '0000')
  assert.equal(fileMode(null), '—')
  assert.equal(fileMode(undefined), '—')
  assert.equal(fileMode(-1), '—')
})

test('integrity changes read as plain words', () => {
  assert.equal(changeLabel('appeared'), 'Appeared')
  assert.equal(changeLabel('type_changed'), 'Replaced with another type')
  assert.equal(changeLabel('anything-else'), 'Changed')
  assert.equal(changedFields(['sha256', 'mode']), 'content, permissions')
  assert.equal(changedFields(undefined), '')
})

test('a never-collected view is unknown, not empty', () => {
  assert.equal(collectionState(null).state, 'never')
  assert.match(collectionState(undefined).text, /unknown, not empty/)
})

test('a partial or failed collection is never shown as complete', () => {
  assert.equal(collectionState({ status: 'succeeded' }).state, 'covered')
  const partial = collectionState({ status: 'partial', last_complete_at: '2026-12-01T00:00:00Z' })
  assert.equal(partial.state, 'partial')
  assert.match(partial.text, /stored before/)
  const failed = collectionState({ status: 'failed', last_complete_at: null })
  assert.equal(failed.state, 'failed')
  assert.match(failed.text, /may be missing entries/)
})

test('page labels count from one', () => {
  assert.equal(pageLabel(0, 0, 0), 'none')
  assert.equal(pageLabel(0, 100, 2500), '1–100 of 2,500')
  assert.equal(pageLabel(100, 3, 103), '101–103 of 103')
  assert.equal(shortHash('a'.repeat(64)), `${'a'.repeat(12)}…`)
  assert.equal(shortHash(null), '—')
})

test('the reviewed state echoes only what the observation shows', () => {
  const sha = 'a'.repeat(64)
  assert.deepEqual(
    reviewedState({ file_type: 'file', sha256: sha, mode: 420, uid: 0, gid: 0, extra: 'x' }),
    { file_type: 'file', sha256: sha, mode: 420, uid: 0, gid: 0 },
  )
  assert.deepEqual(reviewedState({ file_type: 'missing' }), { file_type: 'missing' })
  assert.equal(reviewedState(null), null)
  assert.equal(reviewedState({ sha256: sha }), null)
})
