export interface NavEntry {
  to: string
  label: string
  glyph: string
  hint?: string
  /** Other pages that belong to this entry. */
  also?: string[]
}

export interface NavGroup {
  label: string
  items: NavEntry[]
}

export const MAIN: NavEntry[] = [
  { to: '/', label: 'Home', glyph: 'home', hint: 'how things look' },
  { to: '/findings', label: 'Problems', glyph: 'kinds', hint: 'what to update or remove' },
  { to: '/nodes', label: 'My devices', glyph: 'nodes', hint: 'computers Athena watches' },
  { to: '/approvals', label: 'Fixes', glyph: 'approvals', hint: 'waiting for you, and already made', also: ['/changes'] },
]

const ADVANCED: NavGroup[] = [
  {
    label: 'Investigate',
    items: [
      { to: '/queue', label: 'Decision queue', glyph: 'today', hint: 'problems ranked by risk' },
      { to: '/kind-findings', label: 'Other warnings', glyph: 'findings', hint: 'risky files and settings' },
      { to: '/code', label: 'Secrets & config', glyph: 'code' },
      { to: '/playbooks', label: 'Playbooks', glyph: 'playbooks' },
    ],
  },
  {
    label: 'What is watched',
    items: [
      { to: '/assets', label: 'Assets', glyph: 'assets', hint: 'devices, services, images and code' },
      { to: '/ai', label: 'AI assets', glyph: 'ai' },
      { to: '/coverage', label: 'Coverage', glyph: 'coverage', hint: 'what has not been checked' },
      { to: '/intel', label: 'Intelligence', glyph: 'intel', hint: 'lists of known problems' },
    ],
  },
  {
    label: 'Records',
    items: [
      { to: '/reports', label: 'Reports', glyph: 'reports' },
      { to: '/metrics', label: 'Metrics', glyph: 'metrics' },
      { to: '/activity', label: 'Activity', glyph: 'activity', hint: 'audit trail' },
    ],
  },
]

const ADMIN: NavGroup = {
  label: 'Admin',
  items: [
    { to: '/users', label: 'Users', glyph: 'users' },
    { to: '/channels', label: 'Channels', glyph: 'channels', hint: 'where alerts are sent' },
  ],
}

export function advancedGroups(admin: boolean): NavGroup[] {
  return admin ? [...ADVANCED, ADMIN] : ADVANCED
}

export function isCurrent(entry: Pick<NavEntry, 'to' | 'also'>, path: string): boolean {
  if (entry.to === '/') return path === '/'
  return [entry.to, ...(entry.also ?? [])].some(to => path === to || path.startsWith(`${to}/`))
}
