<script setup lang="ts">
useHead({ title: 'Channels' })

type Kind = 'slack' | 'telegram' | 'email' | 'webhook' | 'ticket_webhook' | 'jira' | 'servicenow'

const TICKET_KINDS: Kind[] = ['ticket_webhook', 'jira', 'servicenow']

interface ChannelRow {
  id: string
  name: string
  kind: Kind
  host: string
  min_urgency: 'urgent' | 'routine'
  enabled: boolean
  created_by: string
  created_at: string
}

interface DeliveryRow {
  id: string
  purpose: string
  state: string
  attempts: number
  max_attempts: number
  last_status: number | null
  last_error: string | null
  ticket_key: string | null
  ticket_url: string | null
  created_at: string
}

const KINDS: { value: Kind; label: string }[] = [
  { value: 'slack', label: 'Slack' },
  { value: 'telegram', label: 'Telegram' },
  { value: 'email', label: 'Email' },
  { value: 'webhook', label: 'Signed webhook' },
  { value: 'ticket_webhook', label: 'Ticket connector (signed webhook)' },
  { value: 'jira', label: 'Ticket connector (Jira Cloud)' },
  { value: 'servicenow', label: 'Ticket connector (ServiceNow)' },
]

const { data: me } = await useMe()
if (!me.value) await navigateTo('/login')
else if (!showsAdminNav(me.value)) await navigateTo('/')

const { data: channels, pending, error, refresh } = await useAsyncData('notify-channels', () =>
  api<ChannelRow[]>('notify/channels'),
)

const form = reactive({
  name: '',
  kind: 'slack' as Kind,
  minUrgency: 'urgent' as 'urgent' | 'routine',
  webhookUrl: '',
  botToken: '',
  chatId: '',
  smtpHost: '',
  smtpPort: 587,
  tlsMode: 'starttls' as 'starttls' | 'implicit',
  username: '',
  password: '',
  sender: '',
  recipients: '',
  url: '',
  signingSecret: '',
  siteUrl: '',
  jiraEmail: '',
  apiToken: '',
  projectKey: '',
  issueType: 'Task',
})

const busy = ref(false)
const failed = ref<string | null>(null)
const notice = ref<string | null>(null)
const confirmingIdentity = ref(false)
const stepUpPassword = ref('')
const totpCode = ref('')
const pendingAction = ref<{ label: string; run: () => Promise<void> } | null>(null)
const log = ref<{ channel: ChannelRow; rows: DeliveryRow[] } | null>(null)

function kindLabel(kind: string) {
  return KINDS.find((k) => k.value === kind)?.label ?? kind
}

function clearSecrets() {
  form.webhookUrl = ''
  form.botToken = ''
  form.password = ''
  form.signingSecret = ''
  form.url = ''
  form.apiToken = ''
}

function isTicketKind(kind: string) {
  return (TICKET_KINDS as string[]).includes(kind)
}

function safeTicketUrl(url: string | null) {
  return url && url.startsWith('https://') ? url : null
}

function config(): Record<string, unknown> {
  switch (form.kind) {
    case 'slack':
      return { webhook_url: form.webhookUrl.trim() }
    case 'telegram':
      return { bot_token: form.botToken.trim(), chat_id: form.chatId.trim() }
    case 'email':
      return {
        smtp_host: form.smtpHost.trim(),
        smtp_port: Number(form.smtpPort),
        tls_mode: form.tlsMode,
        username: form.username.trim(),
        password: form.password,
        sender: form.sender.trim(),
        recipients: form.recipients.split(',').map((r) => r.trim()).filter(Boolean),
      }
    case 'jira':
      return {
        site_url: form.siteUrl.trim(),
        email: form.jiraEmail.trim(),
        api_token: form.apiToken,
        project_key: form.projectKey.trim(),
        issue_type: form.issueType.trim(),
      }
    case 'servicenow':
      return { site_url: form.siteUrl.trim(), username: form.username.trim(), password: form.password }
    default:
      return { url: form.url.trim(), signing_secret: form.signingSecret }
  }
}

async function perform(label: string, run: () => Promise<void>) {
  busy.value = true
  failed.value = null
  notice.value = null
  try {
    await run()
    pendingAction.value = null
    await refresh()
  } catch (e: any) {
    if (isStepUpRequired(e)) {
      pendingAction.value = { label, run }
      confirmingIdentity.value = true
      return
    }
    failed.value = errorDetail(e, `${label} did not complete.`)
  } finally {
    busy.value = false
  }
}

async function confirmIdentity() {
  const action = pendingAction.value
  if (!action) return
  busy.value = true
  failed.value = null
  try {
    await stepUp(stepUpPassword.value, totpCode.value.trim())
  } catch (e: any) {
    failed.value = errorDetail(e, 'Re-authentication failed.')
    busy.value = false
    return
  } finally {
    stepUpPassword.value = ''
    totpCode.value = ''
  }
  confirmingIdentity.value = false
  busy.value = false
  await perform(action.label, action.run)
}

function cancelIdentity() {
  confirmingIdentity.value = false
  pendingAction.value = null
  stepUpPassword.value = ''
  totpCode.value = ''
}

function addChannel() {
  const body = {
    name: form.name.trim(),
    kind: form.kind,
    min_urgency: form.minUrgency,
    config: config(),
  }
  return perform('Add channel', async () => {
    const created = await api<ChannelRow>('notify/channels', { method: 'POST', body })
    clearSecrets()
    form.name = ''
    notice.value = `${created.name} is connected. Send a test to check it.`
  })
}

function testChannel(channel: ChannelRow) {
  return perform('Test', async () => {
    await api(`notify/channels/${channel.id}/test`, { method: 'POST' })
    notice.value = `A test message to ${channel.name} is queued.`
  })
}

function disableChannel(channel: ChannelRow) {
  return perform('Disable', async () => {
    await api(`notify/channels/${channel.id}/disable`, { method: 'POST' })
    notice.value = `${channel.name} is disabled. Nothing more is sent to it.`
  })
}

async function showLog(channel: ChannelRow) {
  failed.value = null
  try {
    const rows = await api<DeliveryRow[]>(`notify/channels/${channel.id}/deliveries`)
    log.value = { channel, rows }
  } catch (e: any) {
    failed.value = errorDetail(e, 'The delivery log did not load.')
  }
}
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div class="page-title">
        <h1>Channels</h1>
        <p>
          Where Athena reaches people outside the dashboard. Messages carry ids, severity, counts and a
          link only. Secrets are sealed when saved and never shown again.
        </p>
      </div>
      <div class="actions">
        <button class="btn" :disabled="pending" @click="refresh()">Refresh</button>
      </div>
    </div>

    <section class="card panel">
      <h2>Add a channel</h2>
      <div class="grid">
        <label class="field">
          <span class="lbl">Name</span>
          <input v-model="form.name" autocomplete="off" maxlength="80" />
        </label>
        <label class="field">
          <span class="lbl">Kind</span>
          <select v-model="form.kind">
            <option v-for="k in KINDS" :key="k.value" :value="k.value">{{ k.label }}</option>
          </select>
        </label>
        <label v-if="!isTicketKind(form.kind)" class="field">
          <span class="lbl">Send</span>
          <select v-model="form.minUrgency">
            <option value="urgent">Urgent only</option>
            <option value="routine">Urgent and routine</option>
          </select>
        </label>

        <label v-if="form.kind === 'slack'" class="field wide">
          <span class="lbl">Incoming webhook URL</span>
          <input v-model="form.webhookUrl" type="password" autocomplete="off" />
        </label>

        <template v-if="form.kind === 'telegram'">
          <label class="field wide">
            <span class="lbl">Bot token</span>
            <input v-model="form.botToken" type="password" autocomplete="off" />
          </label>
          <label class="field">
            <span class="lbl">Chat id</span>
            <input v-model="form.chatId" class="mono" autocomplete="off" />
          </label>
        </template>

        <template v-if="form.kind === 'email'">
          <label class="field">
            <span class="lbl">SMTP host</span>
            <input v-model="form.smtpHost" autocomplete="off" />
          </label>
          <label class="field">
            <span class="lbl">Port</span>
            <input v-model.number="form.smtpPort" type="number" min="1" max="65535" />
          </label>
          <label class="field">
            <span class="lbl">TLS</span>
            <select v-model="form.tlsMode">
              <option value="starttls">STARTTLS</option>
              <option value="implicit">Implicit TLS</option>
            </select>
          </label>
          <label class="field">
            <span class="lbl">Username</span>
            <input v-model="form.username" autocomplete="off" />
          </label>
          <label class="field">
            <span class="lbl">Password</span>
            <input v-model="form.password" type="password" autocomplete="new-password" />
          </label>
          <label class="field">
            <span class="lbl">From</span>
            <input v-model="form.sender" type="email" autocomplete="off" />
          </label>
          <label class="field wide">
            <span class="lbl">To (comma-separated)</span>
            <input v-model="form.recipients" autocomplete="off" />
          </label>
        </template>

        <template v-if="form.kind === 'jira' || form.kind === 'servicenow'">
          <label class="field wide">
            <span class="lbl">Site URL (https origin)</span>
            <input v-model="form.siteUrl" autocomplete="off" placeholder="https://example.atlassian.net" />
          </label>
        </template>

        <template v-if="form.kind === 'jira'">
          <label class="field">
            <span class="lbl">Account email</span>
            <input v-model="form.jiraEmail" type="email" autocomplete="off" />
          </label>
          <label class="field">
            <span class="lbl">API token</span>
            <input v-model="form.apiToken" type="password" autocomplete="off" />
          </label>
          <label class="field">
            <span class="lbl">Project key</span>
            <input v-model="form.projectKey" class="mono" autocomplete="off" maxlength="10" />
          </label>
          <label class="field">
            <span class="lbl">Issue type</span>
            <input v-model="form.issueType" autocomplete="off" maxlength="40" />
          </label>
        </template>

        <template v-if="form.kind === 'servicenow'">
          <label class="field">
            <span class="lbl">Username</span>
            <input v-model="form.username" autocomplete="off" />
          </label>
          <label class="field">
            <span class="lbl">Password</span>
            <input v-model="form.password" type="password" autocomplete="new-password" />
          </label>
        </template>

        <template v-if="form.kind === 'webhook' || form.kind === 'ticket_webhook'">
          <label class="field wide">
            <span class="lbl">HTTPS URL</span>
            <input v-model="form.url" type="password" autocomplete="off" />
          </label>
          <label class="field wide">
            <span class="lbl">Signing secret (at least 32 characters)</span>
            <input v-model="form.signingSecret" type="password" autocomplete="off" />
          </label>
        </template>
      </div>
      <div class="acts">
        <button class="btn primary" :disabled="busy || !form.name.trim()" @click="addChannel">Add channel</button>
      </div>
    </section>

    <section v-if="confirmingIdentity" class="card panel stepup" role="group" aria-labelledby="stepup-title">
      <h2 id="stepup-title">Confirm it is you</h2>
      <p class="lead">{{ pendingAction?.label }} needs a fresh sign-in confirmation.</p>
      <label class="field">
        <span class="lbl">Password</span>
        <input v-model="stepUpPassword" type="password" autocomplete="current-password" />
      </label>
      <label v-if="me?.mfa_enabled" class="field">
        <span class="lbl">Authenticator code</span>
        <input v-model="totpCode" class="mono" inputmode="numeric" autocomplete="one-time-code" maxlength="6" />
      </label>
      <div class="acts">
        <button class="btn" @click="cancelIdentity">Cancel</button>
        <button class="btn primary" :disabled="busy || !stepUpReady(stepUpPassword, totpCode, !!me?.mfa_enabled)"
                @click="confirmIdentity">Confirm and continue</button>
      </div>
    </section>

    <p v-if="failed" class="failed" role="alert">{{ failed }}</p>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>

    <StateBlock v-if="error" kind="error" title="Cannot read the channels">
      {{ errorDetail(error, 'The list did not load.') }}
      <template #actions><button class="btn primary" @click="refresh()">Retry</button></template>
    </StateBlock>

    <section v-else-if="channels" class="card">
      <table class="rows">
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">Kind</th>
            <th scope="col">Host</th>
            <th scope="col">Sends</th>
            <th scope="col">Status</th>
            <th scope="col"><span class="sr">Actions</span></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="c in channels" :key="c.id" :class="{ off: !c.enabled }">
            <td class="wrap">{{ c.name }}</td>
            <td>{{ kindLabel(c.kind) }}</td>
            <td class="mono wrap">{{ c.host }}</td>
            <td>{{ isTicketKind(c.kind) ? 'Tickets' : c.min_urgency === 'urgent' ? 'Urgent' : 'All' }}</td>
            <td>{{ c.enabled ? 'Enabled' : 'Disabled' }}</td>
            <td class="rowacts">
              <button class="btn" :disabled="busy" @click="showLog(c)">Log</button>
              <template v-if="c.enabled">
                <button class="btn" :disabled="busy" @click="testChannel(c)">Test</button>
                <button class="btn" :disabled="busy" @click="disableChannel(c)">Disable</button>
              </template>
            </td>
          </tr>
        </tbody>
      </table>
    </section>

    <section v-if="log" class="card panel">
      <h2>Deliveries to {{ log.channel.name }}</h2>
      <p v-if="!log.rows.length" class="lead">Nothing has been sent yet.</p>
      <table v-else class="rows">
        <thead>
          <tr>
            <th scope="col">Queued</th>
            <th scope="col">Purpose</th>
            <th scope="col">State</th>
            <th scope="col">Attempts</th>
            <th scope="col">Last result</th>
            <th scope="col">Ticket</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="d in log.rows" :key="d.id">
            <td>{{ new Date(d.created_at).toLocaleString() }}</td>
            <td>{{ d.purpose }}</td>
            <td>{{ d.state }}</td>
            <td>{{ d.attempts }} / {{ d.max_attempts }}</td>
            <td class="wrap">{{ d.last_error ?? (d.last_status ? `HTTP ${d.last_status}` : '') }}</td>
            <td class="mono">
              <a v-if="safeTicketUrl(d.ticket_url)" :href="safeTicketUrl(d.ticket_url)!" target="_blank" rel="noopener noreferrer">{{ d.ticket_key }}</a>
              <span v-else>{{ d.ticket_key ?? '' }}</span>
            </td>
          </tr>
        </tbody>
      </table>
      <div class="acts"><button class="btn" @click="log = null">Close</button></div>
    </section>
  </div>
</template>

<style scoped>
.panel { display: flex; flex-direction: column; gap: .7rem; padding: 1.1rem 1.25rem; margin-bottom: 1rem; }
.stepup { max-width: 34rem; border-color: var(--ink-muted); }
h2 { margin: 0; font-size: 1rem; font-weight: 640; text-transform: none; color: var(--ink); }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(12rem, 1fr)); gap: .6rem; }
.wide { grid-column: span 2; }
.field { display: flex; flex-direction: column; gap: .35rem; }
.lbl { font-size: .74rem; color: var(--ink-muted); }
input, select {
  font: inherit; font-size: .84rem; padding: .42rem .6rem; border-radius: 7px;
  border: 1px solid var(--rule); background: var(--plane); color: var(--ink);
}
.lead { margin: 0; font-size: .84rem; line-height: 1.55; color: var(--ink-2); }
.acts { display: flex; justify-content: flex-end; gap: .5rem; }
.failed { margin: 0 0 1rem; font-size: .82rem; color: var(--crit); }
.notice { margin: 0 0 1rem; font-size: .82rem; color: var(--ink-2); }
.rows { width: 100%; border-collapse: collapse; font-size: .84rem; }
.rows th { text-align: left; font-size: .72rem; font-weight: 600; color: var(--ink-muted);
           padding: .6rem .9rem; border-bottom: 1px solid var(--rule); }
.rows td { padding: .55rem .9rem; border-bottom: 1px solid var(--rule); vertical-align: middle; }
.rows tr:last-child td { border-bottom: 0; }
.rows tr.off td { color: var(--ink-muted); }
.wrap { overflow-wrap: anywhere; }
.rowacts { display: flex; gap: .4rem; justify-content: flex-end; flex-wrap: wrap; }
.sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); }
</style>
