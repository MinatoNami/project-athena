export const FINDING_KINDS = [
  'secret', 'misconfiguration', 'exposure', 'malicious_package', 'ai_asset',
] as const
export type FindingKind = (typeof FINDING_KINDS)[number]
export type FindingKindFilter = 'all' | FindingKind
export const FINDING_STATES = ['open', 'closed', 'all'] as const
export type FindingStateFilter = (typeof FINDING_STATES)[number]

export const FINDING_KIND_LABELS: Record<FindingKind, { tag: string, filter: string }> = {
  secret: { tag: 'secret', filter: 'Secrets' },
  misconfiguration: { tag: 'config', filter: 'Misconfigurations' },
  exposure: { tag: 'exposure', filter: 'Exposures' },
  malicious_package: { tag: 'malware', filter: 'Malicious packages' },
  ai_asset: { tag: 'AI asset', filter: 'AI assets' },
}

export function isFindingKind(value: unknown): value is FindingKind {
  return FINDING_KINDS.includes(value as FindingKind)
}

export function findingKindFilter(value: unknown): FindingKindFilter {
  return isFindingKind(value) ? value : 'all'
}

export function findingStateFilter(value: unknown): FindingStateFilter {
  return FINDING_STATES.includes(value as FindingStateFilter)
    ? (value as FindingStateFilter)
    : 'open'
}

export function findingKindTag(kind: string): string {
  return isFindingKind(kind) ? FINDING_KIND_LABELS[kind].tag : kind
}

export function isUrgentKind(kind: string): boolean {
  return kind === 'secret' || kind === 'malicious_package'
}

export interface FindingSubjectLike {
  asset?: { display_name: string } | null
  node?: { display_name: string } | null
  cloud_resource_ref?: string | null
  identity_ref?: string | null
}

export function subjectLabel(subject: FindingSubjectLike): string {
  const parts = [
    subject.asset?.display_name,
    subject.node ? `node ${subject.node.display_name}` : null,
    subject.cloud_resource_ref,
    subject.identity_ref,
  ].filter((p): p is string => Boolean(p))
  return parts.length ? parts.join(' · ') : 'no subject'
}
