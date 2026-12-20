export const HOST_TABS = [
  { id: 'processes', label: 'Processes', path: 'processes' },
  { id: 'services', label: 'Services', path: 'services' },
  { id: 'files', label: 'Files', path: 'files' },
  { id: 'binaries', label: 'Binaries', path: 'binaries' },
  { id: 'auth', label: 'Sign-ins', path: 'auth-events' },
] as const

export type HostTab = (typeof HOST_TABS)[number]['id']

export const HOST_TAB_IDS: readonly HostTab[] = HOST_TABS.map(t => t.id)

export const HOST_PAGE_SIZE = 100

export function hostTab(value: unknown): HostTab {
  return HOST_TAB_IDS.includes(value as HostTab) ? (value as HostTab) : 'processes'
}

export function hostTabPath(tab: HostTab): string {
  return HOST_TABS.find(t => t.id === tab)!.path
}

export function fileMode(mode: number | null | undefined): string {
  if (mode === null || mode === undefined || !Number.isInteger(mode) || mode < 0) return '—'
  return mode.toString(8).padStart(4, '0')
}

const CHANGE_LABELS: Record<string, string> = {
  modified: 'Changed',
  type_changed: 'Replaced with another type',
  appeared: 'Appeared',
  disappeared: 'Disappeared',
}

export function changeLabel(change: string | null | undefined): string {
  return (change && CHANGE_LABELS[change]) || 'Changed'
}

const FIELD_LABELS: Record<string, string> = {
  sha256: 'content',
  mode: 'permissions',
  uid: 'owner',
  gid: 'group',
  file_type: 'type',
}

export function changedFields(fields: readonly string[] | null | undefined): string {
  return (fields ?? []).map(f => FIELD_LABELS[f] ?? f).join(', ')
}

export interface Collection {
  status: string
  started_at?: string | null
  finished_at?: string | null
  error?: string | null
  last_complete_at?: string | null
}

export interface CollectionState {
  state: 'never' | 'covered' | 'partial' | 'failed'
  text: string
}

export function collectionState(collection: Collection | null | undefined): CollectionState {
  if (!collection) {
    return { state: 'never', text: 'Never collected from this node: unknown, not empty.' }
  }
  if (collection.status === 'succeeded') {
    return { state: 'covered', text: 'Last collection was complete.' }
  }
  const since = collection.last_complete_at
    ? 'Showing what was stored before; the last complete collection is older.'
    : 'No collection has ever been complete, so this list may be missing entries.'
  if (collection.status === 'partial') {
    return { state: 'partial', text: `Last collection was partial. ${since}` }
  }
  return { state: 'failed', text: `Last collection did not finish (${collection.status}). ${since}` }
}

export function pageLabel(offset: number, count: number, total: number): string {
  if (!total) return 'none'
  return `${(offset + 1).toLocaleString('en')}–${(offset + count).toLocaleString('en')} of ${total.toLocaleString('en')}`
}

export function shortHash(hash: string | null | undefined): string {
  return hash ? `${hash.slice(0, 12)}…` : '—'
}
