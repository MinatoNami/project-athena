export interface NavEntry {
  to: string
  label: string
  glyph: string
  hint?: string
}

export interface NavGroup {
  label: string
  items: NavEntry[]
}

const GROUPS: NavGroup[] = [
  {
    label: 'Work',
    items: [
      { to: '/', label: 'Today', glyph: 'today', hint: 'what needs you, ranked' },
      { to: '/findings', label: 'Findings', glyph: 'findings', hint: 'known vulnerabilities' },
      { to: '/code', label: 'Secrets & config', glyph: 'code' },
      { to: '/kind-findings', label: 'Other findings', glyph: 'kinds' },
    ],
  },
  {
    label: 'Fix',
    items: [
      { to: '/approvals', label: 'Approvals', glyph: 'approvals', hint: 'fixes waiting for a person' },
      { to: '/changes', label: 'Changes', glyph: 'changes', hint: 'applied fixes and rollbacks' },
      { to: '/playbooks', label: 'Playbooks', glyph: 'playbooks' },
    ],
  },
  {
    label: 'Estate',
    items: [
      { to: '/assets', label: 'Assets', glyph: 'assets' },
      { to: '/nodes', label: 'Nodes', glyph: 'nodes', hint: 'hosts running the agent' },
      { to: '/ai', label: 'AI assets', glyph: 'ai' },
      { to: '/coverage', label: 'Coverage', glyph: 'coverage', hint: 'what has not been checked' },
    ],
  },
  {
    label: 'Records',
    items: [
      { to: '/intel', label: 'Intelligence', glyph: 'intel', hint: 'vulnerability feeds' },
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

export function navGroups(admin: boolean): NavGroup[] {
  return admin ? [...GROUPS, ADMIN] : GROUPS
}
