import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  answersComplete,
  canOperatePlaybooks,
  emptyAnswers,
  isFindingId,
  openTasks,
  stepStateLabel,
  taskCompletion,
  waitingSteps,
  type RunDetail,
  type RunStep,
} from '../../utils/playbooks.ts'

function step(overrides: Partial<RunStep>): RunStep {
  return {
    step_id: 'action--1',
    name: 'Assess',
    type: 'action',
    kind: 'human',
    action: null,
    instruction: 'Look',
    outputs: ['compromised', 'containerised'],
    d3fend: 'D3-PA',
    state: 'awaiting_operator',
    outcome: null,
    output: {},
    proposal_id: null,
    reason: null,
    ...overrides,
  }
}

function run(steps: RunStep[], state: RunDetail['state'] = 'active'): RunDetail {
  return {
    id: 'r',
    playbook_id: 'p',
    playbook_name: 'n',
    version: 1,
    finding_id: 'f',
    state,
    failure_reason: null,
    steps,
  }
}

test('only operators and admins act on playbooks', () => {
  assert.equal(canOperatePlaybooks({ role: 'operator' }), true)
  assert.equal(canOperatePlaybooks({ role: 'admin' }), true)
  assert.equal(canOperatePlaybooks({ role: 'viewer' }), false)
  assert.equal(canOperatePlaybooks({ role: 'approver' }), false)
  assert.equal(canOperatePlaybooks(null), false)
})

test('a finding id is a uuid', () => {
  assert.equal(isFindingId(' 7fad1f09-f6e3-4459-859f-30a51b677128 '), true)
  assert.equal(isFindingId('7fad1f09'), false)
  assert.equal(isFindingId("'; drop"), false)
})

test('open tasks are human steps waiting on an active run', () => {
  const waiting = step({})
  const done = step({ step_id: 'action--2', state: 'completed' })
  const executor = step({ step_id: 'action--3', kind: 'executor', state: 'blocked', outputs: [] })
  assert.deepEqual(openTasks(run([waiting, done, executor])), [waiting])
  assert.deepEqual(openTasks(run([waiting], 'failed')), [])
  assert.deepEqual(waitingSteps(run([waiting, executor])), [executor])
})

test('a task needs every declared answer before it succeeds', () => {
  const task = step({})
  const answers = emptyAnswers(task)
  assert.deepEqual(answers, { compromised: null, containerised: null })
  assert.equal(answersComplete(task, answers), false)
  answers.compromised = true
  answers.containerised = false
  assert.equal(answersComplete(task, answers), true)
  assert.deepEqual(taskCompletion(task, 'success', answers, '  seen in logs  '), {
    outcome: 'success',
    output: { compromised: true, containerised: false },
    note: 'seen in logs',
  })
})

test('a failed task sends only the answers given and no empty note', () => {
  const task = step({})
  const body = taskCompletion(task, 'failure', { compromised: true, containerised: null }, '  ')
  assert.deepEqual(body, { outcome: 'failure', output: { compromised: true } })
})

test('step states read as sentences', () => {
  assert.equal(stepStateLabel('awaiting_operator'), 'Waiting for an operator')
  assert.equal(stepStateLabel('ready'), 'Ready to propose')
  assert.equal(stepStateLabel('mystery'), 'mystery')
})
