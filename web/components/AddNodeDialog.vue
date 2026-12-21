<script setup lang="ts">
import type { Me } from '~/composables/useApi'

const emit = defineEmits<{ close: [] }>()

const { data: me } = useNuxtData<Me | null>('me')
const mfaEnabled = computed(() => !!me.value?.mfa_enabled)
const coreUrl = useState<string>('node-core-url', () => '')

type Stage = 'tier' | 'token' | 'expired' | 'enrolled'
const stage = ref<Stage>('tier')
const tier = ref<string>('unknown')
const token = ref<string | null>(null)
const expiresAt = ref<string | null>(null)
const mintedAt = ref(0)
const known = ref<Set<string>>(new Set())
const enrolled = ref<{ id: string; display_name: string } | null>(null)
const now = ref(Date.now())
const copied = ref(false)

const action = useStepUpAction()
const { busy, failed, confirming, password, totpCode } = action

const left = computed(() => countdown(expiresAt.value, now.value))
const command = computed(() => (token.value ? installCommand(coreUrl.value, token.value) : ''))

let timer: ReturnType<typeof setInterval> | null = null
onMounted(() => {
  timer = setInterval(() => {
    now.value = Date.now()
    if (stage.value === 'token' && left.value.expired) dropToken('expired')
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

async function nodeIds(): Promise<Set<string>> {
  const res = await api<{ nodes: { id: string }[] }>('nodes')
  return new Set((res?.nodes ?? []).map(n => n.id))
}

async function mint() {
  await action.perform('Minting a token', async () => {
    known.value = await nodeIds()
    const res = await api<{ token: string; expires_at: string }>('nodes/enrol-token', {
      method: 'POST',
      body: { tier: tier.value },
    })
    mintedAt.value = Date.now()
    now.value = mintedAt.value
    token.value = res.token
    expiresAt.value = res.expires_at
    enrolled.value = null
    stage.value = 'token'
  })
}

async function checkEnrolled() {
  if (stage.value !== 'token' && stage.value !== 'expired') return
  if (!mintedAt.value) return
  try {
    const res = await api<{ nodes: { id: string; display_name: string; enrolled_at: string | null }[] }>('nodes')
    const fresh = newlyEnrolled(known.value, res?.nodes ?? [], mintedAt.value)
    if (fresh) {
      enrolled.value = { id: fresh.id, display_name: fresh.display_name }
      dropToken('enrolled')
    }
  } catch {
    // The next nodes event tries again.
  }
}
useEvents(['nodes'], checkEnrolled)

async function copy() {
  if (!command.value) return
  try {
    await navigator.clipboard.writeText(command.value)
    copied.value = true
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
      <p class="lead">
        On the new host, from the unpacked agent bundle, run this as root. It is shown only now:
        closing this dialog forgets it.
      </p>
      <div class="cmd">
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
.cmd { display: flex; gap: .5rem; align-items: flex-start; border: 1px solid var(--rule);
       border-radius: 7px; padding: .55rem .6rem; background: var(--plane); }
.cmd code { flex-grow: 1; font-size: .76rem; word-break: break-all; user-select: all; }
.meta, .waiting { margin: 0; font-size: .78rem; color: var(--ink-muted); }
.warn { color: var(--warn-ink); font-size: .78rem; margin: 0; }
.good { color: var(--good-ink); }
.acts { display: flex; justify-content: flex-end; gap: .5rem; margin-top: .2rem; }
.btn.small { font-size: .72rem; padding: .2rem .5rem; }
.failed { margin: 0; font-size: .78rem; color: var(--crit); }
</style>
