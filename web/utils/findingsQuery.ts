export const FACET_PARAM: Record<string, string> = {
  assessed: 'assessed=true',
  unassessed: 'assessed=false',
  kev: 'kev_only=true',
  malicious: 'malicious=true',
  has_fix: 'has_fix=true',
  no_fix: 'has_fix=false',
  'exposure:internet': 'exposure=internet',
}

const SORTS = ['risk', 'spread', 'recent'] as const
export type FindingSort = (typeof SORTS)[number]

const HELD = ['no_fix', 'baseline', 'suppressed'] as const
export type HeldKind = (typeof HELD)[number]

export interface FindingsView {
  q: string
  /** "ecosystem:name", or empty for every program. */
  program: string
  facets: string[]
  sort: FindingSort
  include: HeldKind[]
}

export function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value)
  } catch {
    return value
  }
}

function single(value: unknown): string {
  const v = Array.isArray(value) ? value[0] : value
  return typeof v === 'string' ? v : ''
}

function listed<T extends string>(value: unknown, allowed: readonly T[]): T[] {
  const asked = single(value).split(',')
  return allowed.filter(a => asked.includes(a))
}

export function parseFindingsQuery(query: Record<string, unknown>): FindingsView {
  const sort = single(query.sort) as FindingSort
  return {
    q: single(query.q).slice(0, 255),
    program: single(query.program).slice(0, 255),
    facets: listed(query.show, Object.keys(FACET_PARAM)),
    sort: SORTS.includes(sort) ? sort : 'risk',
    include: listed(query.include, HELD),
  }
}

/** The same view as route query values. Defaults are left out so the URL stays short. */
export function findingsRouteQuery(view: FindingsView): Record<string, string> {
  const out: Record<string, string> = {}
  if (view.q.trim()) out.q = view.q.trim()
  if (view.program) out.program = view.program
  if (view.facets.length) out.show = view.facets.join(',')
  if (view.sort !== 'risk') out.sort = view.sort
  if (view.include.length) out.include = view.include.join(',')
  return out
}

/**
 * `plain` orders by the rating the plain view shows, not by risk score, and always lists problems
 * without an update, because the programs above the list count them.
 */
export function findingsApiParams(view: FindingsView, plain = false): string {
  const sort = plain && view.sort === 'risk' ? 'level' : view.sort
  const include = HELD.filter(k => view.include.includes(k) || (plain && k === 'no_fix'))
  const parts = ['limit=50', `sort=${sort}`, ...include.map(k => `include_${k}=true`)]
  if (view.q.trim()) parts.push(`q=${encodeURIComponent(view.q.trim())}`)
  if (view.program) parts.push(`program=${encodeURIComponent(view.program)}`)
  for (const id of view.facets) if (FACET_PARAM[id]) parts.push(FACET_PARAM[id])
  return parts.join('&')
}
