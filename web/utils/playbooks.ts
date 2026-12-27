export interface RunStep {
  step_id: string
  name: string
  type: string
  kind: 'control' | 'executor' | 'human'
  action: string | null
  instruction: string | null
  outputs: string[]
  d3fend: string | null
  state: string
  outcome: string | null
  output: Record<string, unknown>
  proposal_id: string | null
  reason: string | null
}

export interface RunDetail {
  id: string
  playbook_id: string
  playbook_name: string
  version: number
  finding_id: string
  state: 'active' | 'completed' | 'failed'
  failure_reason: string | null
  steps: RunStep[]
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

export function isFindingId(value: string): boolean {
  return UUID.test(value.trim())
}

export function canOperatePlaybooks(me: { role?: string } | null | undefined): boolean {
  return me?.role === 'operator' || me?.role === 'admin'
}

export function openTasks(run: RunDetail | null | undefined): RunStep[] {
  if (!run || run.state !== 'active') return []
  return run.steps.filter((s) => s.kind === 'human' && s.state === 'awaiting_operator')
}

export function waitingSteps(run: RunDetail | null | undefined): RunStep[] {
  if (!run || run.state !== 'active') return []
  return run.steps.filter((s) => s.kind === 'executor' && ['blocked', 'ready', 'proposed'].includes(s.state))
}

export function emptyAnswers(step: RunStep): Record<string, boolean | null> {
  return Object.fromEntries(step.outputs.map((name) => [name, null]))
}

export function answersComplete(step: RunStep, answers: Record<string, boolean | null>): boolean {
  return step.outputs.every((name) => typeof answers[name] === 'boolean')
}

export function taskCompletion(
  step: RunStep,
  outcome: 'success' | 'failure',
  answers: Record<string, boolean | null>,
  note: string,
): { outcome: 'success' | 'failure'; output: Record<string, boolean>; note?: string } {
  const output: Record<string, boolean> = {}
  for (const name of step.outputs) {
    const value = answers[name]
    if (typeof value === 'boolean') output[name] = value
  }
  const body: { outcome: 'success' | 'failure'; output: Record<string, boolean>; note?: string } = {
    outcome,
    output,
  }
  const trimmed = note.trim()
  if (trimmed) body.note = trimmed.slice(0, 500)
  return body
}

export function stepStateLabel(state: string): string {
  switch (state) {
    case 'awaiting_operator':
      return 'Waiting for an operator'
    case 'proposed':
      return 'Proposed, waiting for approval'
    case 'ready':
      return 'Ready to propose'
    case 'blocked':
      return 'Blocked'
    case 'joining':
      return 'Waiting for parallel branches'
    case 'completed':
      return 'Done'
    case 'failed':
      return 'Failed'
    default:
      return state
  }
}
