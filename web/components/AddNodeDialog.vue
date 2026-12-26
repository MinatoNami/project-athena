<script setup lang="ts">
import type { Me } from '~/composables/useApi'
import type { EnrolTokenStatus, InstallSystem } from '~/utils/fleet'

const emit = defineEmits<{ close: [] }>()

const { data: me } = useNuxtData<Me | null>('me')
const mfaEnabled = computed(() => !!me.value?.mfa_enabled)
const coreUrl = useState<string>('node-core-url', () => '')

type Stage = 'tier' | 'token' | 'expired' | 'enrolled'
const stage = ref<Stage>('tier')
const tier = ref<string>('unknown')
const token = ref<string | null>(null)
const expiresAt = ref<string | null>(null)
/** Identifies the minted token to core; unlike the token itself it is not a secret. */
const tokenId = ref<string | null>(null)
const enrolled = ref<{ id: string; display_name: string } | null>(null)
const now = ref(Date.now())
const copied = ref(false)
const system = ref<InstallSystem>('linux')
const target = computed(() => INSTALL_SYSTEMS.find(s => s.key === system.value)!)

const action = useStepUpAction()
const { busy, failed, confirming, password, totpCode } = action

const left = computed(() => countdown(expiresAt.value, now.value))
const command = computed(() => (token.value ? installCommand(system.value, coreUrl.value, token.value) : ''))
// "Copied" is only true of the command that was on screen.
watch(command, () => { copied.value = false })

let timer: ReturnType<typeof setInterval> | null = null
onMounted(() => {
  timer = setInterval(() => {
    now.value = Date.now()
    if (stage.value === 'token' && left.value.expired) {
      dropToken('expired')
      checkEnrolled()
    }
  }, 1000)
})
onBeforeUnmount(() => {
  if (timer) clearInterval(timer)
  token.value = null
})

function dropToken(next: Stage) {
  token.value = null
  copied.value = false
  stage.value = next
}

async function mint() {
  await action.perform('Minting a token', async () => {
    const res = await api<{ id: string; token: string; expires_at: string }>('nodes/enrol-token', {
      method: 'POST',
      body: { tier: tier.value },
    })
    now.value = Date.now()
    tokenId.value = res.id
    token.value = res.token
    expiresAt.value = res.expires_at
    enrolled.value = null
    stage.value = 'token'
  })
}

async function checkEnrolled() {
  const id = tokenId.value
  if (!id || (stage.value !== 'token' && stage.value !== 'expired')) return
  try {
    const node = enrolledNode(id, await api<EnrolTokenStatus>(`nodes/enrol-token/${id}`))
    // The dialog may have moved on to another token while this was in flight.
    if (!node || tokenId.value !== id) return
    enrolled.value = node
    dropToken('enrolled')
  } catch {
    // The next nodes event tries again.
  }
}
useEvents(['nodes'], checkEnrolled)

async function copy() {
  const text = command.value
  if (!text) return
  try {
    await navigator.clipboard.writeText(text)
    copied.value = command.value === text
  } catch {
    copied.value = false
  }
}

function close() {
  dropToken('tier')
  emit('close')
}
</script>

<template>
  <ModalDialog title="Add a node" label-id="add-node-title" @close="close">
    <template v-if="stage === 'tier'">
      <p class="lead">
        Mint a one-time enrolment token for a new host. The token is shown once and lasts 15
        minutes; run the install command on the host before it runs out.
      </p>
      <label class="field">
        <span class="lbl">Tier of the host</span>
        <select v-model="tier" :disabled="confirming">
          <option v-for="t in ENROL_TIERS" :key="t" :value="t">{{ t === 'unknown' ? 'unset' : t }}</option>
        </select>
      </label>
      <div v-if="!confirming" class="acts">
        <button class="btn primary" :disabled="busy" @click="mint">Mint token</button>
        <button class="btn" type="button" @click="close">Cancel</button>
      </div>
      <StepUpPrompt
        v-else v-model:password="password" v-model:totp-code="totpCode"
        :busy="busy" :mfa-enabled="mfaEnabled" action="mint an enrolment token"
        @confirm="action.confirm" @cancel="action.cancel"
      />
    </template>

    <template v-else-if="stage === 'token'">
      <div class="field">
        <span id="add-node-system" class="lbl">System of the host</span>
        <div class="seg systems" role="group" aria-labelledby="add-node-system">
          <button
            v-for="s in INSTALL_SYSTEMS" :key="s.key" type="button"
            :class="{ on: system === s.key }" :aria-pressed="system === s.key" @click="system = s.key"
          >{{ s.label }}</button>
        </div>
      </div>
      <p v-if="!target.binary" class="lead">
        On the new host, from the unpacked agent bundle, run this as root. It is shown only now:
        closing this dialog forgets it.
      </p>
      <p v-else class="lead">
        On the Mac, put <code>{{ target.binary }}</code> and its signed bundle
        <code>{{ target.binary }}.sigstore.json</code> from the Athena release in the top folder of
        an Athena checkout, and run this there. The command is shown only now: closing this dialog
        forgets it.
      </p>
      <p v-if="target.binary" class="lead">
        The installer checks the signature with <code>cosign</code>, and refuses a copy that anyone
        but root can change, such as Homebrew's. To set one up first, follow “Installing cosign” in
        <code>deploy/node/README.md</code>.
      </p>
      <span id="add-node-command" class="lbl">Install command for {{ target.label }}</span>
      <div class="cmd" role="group" aria-labelledby="add-node-command">
        <code class="mono">{{ command }}</code>
        <button class="btn small" type="button" @click="copy">{{ copied ? 'Copied' : 'Copy' }}</button>
      </div>
      <p v-if="!coreUrl" class="warn">
        Replace <code>&lt;core-url&gt;</code> with the address this host reaches core on: core's
        address on a private overlay, or the root of a gateway that forwards the agent paths. The
        dashboard's own address does not work for agents. Set <code>ATHENA_NODE_CORE_URL</code> to
        fill this in.
      </p>
      <p class="meta" role="timer" aria-live="off">
        Tier {{ tier === 'unknown' ? 'unset' : tier }} · expires in
        <strong class="mono tnum" :class="{ warn: left.seconds < 120 }">{{ left.label }}</strong>
      </p>
      <p class="waiting" role="status">Waiting for the node to enrol…</p>
      <div class="acts">
        <button class="btn" type="button" @click="close">Close</button>
      </div>
    </template>

    <template v-else-if="stage === 'expired'">
      <p class="lead warn" role="status">
        The token expired before a node enrolled with it. It can no longer be used.
      </p>
      <div class="acts">
        <button class="btn primary" :disabled="busy" @click="stage = 'tier'">Mint a new token</button>
        <button class="btn" type="button" @click="close">Close</button>
      </div>
    </template>

    <template v-else>
      <p class="lead good" role="status">
        Enrolled: <strong><UntrustedText :text="enrolled?.display_name ?? ''" /></strong>.
        It now appears in the node list.
      </p>
      <div class="acts">
        <NuxtLink v-if="enrolled" :to="`/nodes/${enrolled.id}`" class="btn primary" @click="close">Open node</NuxtLink>
        <button class="btn" type="button" @click="close">Done</button>
      </div>
    </template>

    <p v-if="failed" class="failed" role="alert">{{ failed }}</p>
  </ModalDialog>
</template>

<style scoped>
.lead { margin: 0; font-size: .82rem; line-height: 1.55; color: var(--ink-2); }
.field { display: flex; flex-direction: column; gap: .35rem; margin: 0; }
.lbl { font-size: .76rem; color: var(--ink-2); }
select { font: inherit; font-size: .82rem; padding: .45rem .6rem; border-radius: 7px;
         border: 1px solid var(--rule); background: var(--plane); color: var(--ink); }
.systems { align-self: flex-start; }
.lead code { overflow-wrap: anywhere; }
.cmd { display: flex; gap: .5rem; align-items: flex-start; border: 1px solid var(--rule);
       border-radius: 7px; padding: .55rem .6rem; background: var(--plane); }
.cmd code { flex-grow: 1; font-size: .76rem; word-break: break-all; user-select: all; }
.meta, .waiting { margin: 0; font-size: .78rem; color: var(--ink-muted); }
.warn { color: var(--warn-ink); font-size: .78rem; margin: 0; }
.good { color: var(--good-ink); }
.acts { display: flex; justify-content: flex-end; gap: .5rem; margin-top: .2rem; }
.btn.small { font-size: .72rem; padding: .2rem .5rem; }
.failed { margin: 0; font-size: .78rem; color: var(--crit); }
@media (max-width: 480px) {
  .systems { align-self: stretch; flex-direction: column; }
  .systems button { border-right: 0; text-align: left; }
  .systems button:not(:last-child) { border-bottom: 1px solid var(--rule); }
}
</style>
