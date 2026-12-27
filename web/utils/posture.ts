import { plural } from './days.ts'
import { hoursSinceChecks } from './plain.ts'

/** What the overview endpoints answered. null means that one could not be read. */
export interface Posture {
  findings: any | null
  coverage: any | null
  sources: any[] | null
  nodes: any[] | null
  model: any | null
  unclassified: any | null
}

function facet(findings: any, name: string): number {
  return findings?.facets?.[name]?.total ?? 0
}

export type Verdict = 'unknown' | 'unchecked' | 'needs' | 'unassessed' | 'held' | 'no-matches' | 'clear'

export function everFetched(sources: any[] | null | undefined): boolean {
  return (sources ?? []).some(s => !s.never_succeeded)
}

/** An empty list means something only if there was an inventory and a feed to match it against. */
export function hasBeenChecked(coverage: any | null, sources: any[] | null): boolean {
  const read = (coverage?.assets_total ?? 0) - (coverage?.assets_never_scanned ?? 0)
  return read > 0 && everFetched(sources)
}

export function heldBack(findings: any): number {
  return (findings?.no_fix_available_count ?? 0)
    + (findings?.suppressed_group_count ?? 0)
    + (findings?.baseline_group_count ?? 0)
}

/** Never says "clear" while a finding is unassessed or the counts are unknown. */
export function verdict(p: Posture): Verdict {
  if (!p.findings) return 'unknown'
  if (facet(p.findings, 'needs_attention')) return 'needs'
  if (facet(p.findings, 'waiting')) return 'unassessed'
  if (p.findings.group_count) return 'clear'
  if (heldBack(p.findings)) return 'held'
  if (!p.coverage || !p.sources) return 'unknown'
  return hasBeenChecked(p.coverage, p.sources) ? 'no-matches' : 'unchecked'
}

export function headline(p: Posture): string {
  const needs = facet(p.findings, 'needs_attention')
  const waiting = facet(p.findings, 'waiting')
  switch (verdict(p)) {
    case 'unknown':
      return 'Counts could not be loaded, so this is not an all-clear.'
    case 'unchecked':
      return 'Athena has not checked anything yet.'
    case 'needs':
      return `${plural(needs, 'finding needs', 'findings need')} a decision`
        + (waiting ? `, and ${waiting.toLocaleString()} more ${waiting === 1 ? 'has' : 'have'} not been assessed.` : '.')
    case 'unassessed':
      return `${plural(waiting, 'finding has', 'findings have')} not been assessed, so this is not an all-clear.`
    case 'held':
      return `Nothing is in the queue. ${plural(heldBack(p.findings), 'finding is', 'findings are')} held back.`
    case 'no-matches':
      return 'No known vulnerabilities matched what has been read so far.'
    case 'clear':
      return 'Every finding in the queue has been assessed and none needs a decision.'
        + (heldBack(p.findings) ? ` ${plural(heldBack(p.findings), 'more is', 'more are')} held back.` : '')
  }
}

/** The advisory's own severity, read the way the queue ranks it: the CVSS score first. */
export function publishedSeverity(score?: number | null, severity?: string | null): string | null {
  if (score != null) return score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low'
  const s = severity?.toLowerCase()
  return s && ['critical', 'high', 'medium', 'low'].includes(s) ? s : null
}

export interface Step {
  id: string
  title: string
  why: string
  to: string
  action: string
}

export const MAX_STEPS = 5

function modelProblem(model: any | null): string | null {
  if (!model) return null
  if (!model.reachable) return 'The AI model is not answering'
  if (!model.model_available) return 'The configured AI model is not available'
  return null
}

const CHECKS: Record<string, string> = {
  get_system_info: 'system details',
  list_packages: 'packages',
  list_ports: 'open ports',
  list_services: 'services',
  list_processes: 'processes',
  inspect_docker: 'Docker containers',
  check_file_integrity: 'watched files',
  list_pth_files: 'Python start-up files',
  list_agent_configs: 'AI agent settings',
  list_binaries: 'binaries',
  list_auth_events: 'sign-in events',
}

export function checkName(capability: string): string {
  return CHECKS[capability] ?? capability
}

/** The next things worth doing, most useful first. Each one disappears once it is done. */
export function nextSteps(p: Posture): Step[] {
  const steps: Step[] = []
  const total = p.coverage?.assets_total ?? 0

  if (p.coverage && p.nodes && !total && !p.nodes.length) {
    steps.push({
      id: 'connect', title: 'Connect a device',
      why: 'Athena has nothing to check until a computer is connected.',
      to: '/nodes', action: 'Go to devices',
    })
  }

  if (p.sources && !everFetched(p.sources)) {
    steps.push({
      id: 'feeds', title: 'Download the lists of known problems',
      why: 'Without them, Athena has nothing to compare your software with.',
      to: '/intel', action: 'Open downloads',
    })
  }

  const quietFor = hoursSinceChecks(p.sources)
  if (quietFor) {
    steps.push({
      id: 'stopped', title: 'Automatic checks are not running',
      why: `The lists of known problems were last updated ${plural(quietFor, 'hour')} ago, so newer problems will not show up. `
        + 'Press “Check now” for today, and start Athena’s scheduler to fix it for good.',
      to: '/intel', action: 'See the lists',
    })
  }

  const needs = facet(p.findings, 'needs_attention')
  if (needs) {
    steps.push({
      id: 'decide', title: `Decide on ${plural(needs, 'finding')}`,
      why: 'Scored medium or higher, known to be exploited, or malware.',
      to: '/queue', action: 'Show queue',
    })
  }

  const waiting = facet(p.findings, 'waiting')
  if (waiting) {
    const problem = modelProblem(p.model)
    steps.push({
      id: 'review', title: `Review ${plural(waiting, 'unassessed finding')}`,
      why: problem
        ? `${problem}, so Athena cannot assess them. Until it does, judge them by published severity.`
        : 'These are version matches. Nobody has checked whether they matter here.',
      to: '/findings?show=unassessed', action: 'Review findings',
    })
  }

  const failing = (p.nodes ?? []).filter(n => !n.revoked && n.collection?.failing?.length)
  if (failing.length) {
    const only = failing.length === 1 ? failing[0] : null
    const names = [...new Set<string>(failing.flatMap(n => n.collection.failing))].map(checkName)
    const shown = names.slice(0, 3).join(', ') + (names.length > 3 ? ` and ${names.length - 3} more` : '')
    steps.push({
      id: 'checks', title: `Fix failed checks on ${plural(failing.length, 'device')}`,
      why: `Athena could not check ${shown}, so problems there would not show up.`,
      to: only ? `/nodes/${only.id}` : '/nodes', action: only ? 'Open device' : 'Open devices',
    })
  }

  const never = p.coverage?.assets_never_scanned ?? 0
  if (never) {
    steps.push({
      id: 'unread', title: `${plural(never, 'item has', 'items have')} never been looked inside`,
      why: 'Mostly Docker images and similar. Problems inside them would not show up.',
      to: '/coverage', action: 'See which',
    })
  }

  const groups = p.unclassified?.group_count ?? 0
  if (groups && p.unclassified?.asset_count) {
    steps.push({
      id: 'classify', title: `Say how important ${plural(groups, 'asset group')} ${groups === 1 ? 'is' : 'are'}`,
      why: 'Until you do, importance is a placeholder in every risk score.',
      to: '/assets/classify', action: 'Classify',
    })
  }

  return steps.slice(0, MAX_STEPS)
}

export function intelSummary(intel: any | null | undefined): { text: string; warn: boolean } {
  if (!intel) return { text: 'state unknown', warn: true }
  const sources: any[] = intel.sources ?? []
  if (!everFetched(sources)) return { text: 'never fetched', warn: true }
  const missing = sources.filter(s => s.never_succeeded).length
  if (missing) return { text: `${missing} of ${sources.length} feeds never fetched`, warn: true }
  const age = Math.max(...sources.map(s => s.age_seconds ?? 0))
  const text = age < 5400
    ? `${Math.max(1, Math.round(age / 60))}m old`
    : age < 172800 ? `${Math.round(age / 3600)}h old` : `${Math.round(age / 86400)}d old`
  return { text, warn: !!intel.any_source_stale }
}
