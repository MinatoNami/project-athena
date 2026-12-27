import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  canDraftReports,
  canRecordReportSubmission,
  csafVexPath,
  reportDueText,
  enabledReportingRegimes,
  reportStateLabel,
  type ReportingConfig,
} from '../../utils/reports.ts'

const NOW = new Date('2026-12-21T12:00:00Z')

test('operators draft and only approvers or admins record a submission', () => {
  assert.equal(canDraftReports('operator'), true)
  assert.equal(canDraftReports('admin'), true)
  assert.equal(canDraftReports('approver'), false)
  assert.equal(canDraftReports('viewer'), false)
  assert.equal(canRecordReportSubmission('approver'), true)
  assert.equal(canRecordReportSubmission('admin'), true)
  assert.equal(canRecordReportSubmission('operator'), false)
  assert.equal(canRecordReportSubmission(undefined), false)
})

test('due text counts down, admits overdue and an unstarted clock', () => {
  const base = { state: 'draft' as const, due_basis: 'one month after the notification is submitted' }
  assert.equal(reportDueText({ ...base, due_at: '2026-12-22T00:00:00Z' }, NOW), 'Due in 12 h')
  assert.equal(reportDueText({ ...base, due_at: '2026-12-21T09:00:00Z' }, NOW), 'Overdue by 3 h')
  assert.equal(reportDueText({ ...base, due_at: '2027-01-04T12:00:00Z' }, NOW), 'Due in 14 days')
  assert.equal(reportDueText({ ...base, due_at: null }, NOW), 'Not yet running: one month after the notification is submitted')
  assert.equal(reportDueText({ ...base, due_at: 'nonsense' }, NOW), 'Unknown')
  assert.match(reportDueText({ ...base, state: 'submitted', due_at: '2026-12-21T09:00:00Z' }, NOW), /^Was due 2026-12-21 09:00/)
})

test('state labels never claim Athena submitted anything', () => {
  assert.equal(reportStateLabel('submitted'), 'Submitted by a person')
  assert.equal(reportStateLabel('ready'), 'Ready for a person to submit')
  assert.equal(reportStateLabel('draft'), 'Draft')
})

test('CSAF VEX defaults to 2.0 and opts into 2.1', () => {
  assert.equal(csafVexPath('2.0'), 'export/csaf-vex')
  assert.equal(csafVexPath('2.1'), 'export/csaf-vex?csaf_version=2.1')
  assert.equal(csafVexPath('2.0', 'a b'), 'export/csaf-vex?asset_id=a+b')
})

test('only enabled regimes are offered', () => {
  const config: ReportingConfig = {
    disclaimer: 'x',
    reminder_hours: [12, 3],
    regimes: [
      { regime: 'cra', name: 'CRA', enabled: false, destination: '', triggers: [], products: [] },
      { regime: 'nis2', name: 'NIS2', enabled: true, destination: 'CSIRT', triggers: [] },
    ],
  }
  assert.deepEqual(enabledReportingRegimes(config).map((r) => r.regime), ['nis2'])
  assert.deepEqual(enabledReportingRegimes(null), [])
})
