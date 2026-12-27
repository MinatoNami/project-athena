<script setup lang="ts">
const props = defineProps<{ busy: boolean; mfaEnabled: boolean; action: string }>()
const password = defineModel<string>('password', { required: true })
const totpCode = defineModel<string>('totpCode', { required: true })
const emit = defineEmits<{ confirm: []; cancel: [] }>()

const field = ref<HTMLInputElement | null>(null)
onMounted(() => field.value?.focus())
</script>

<template>
  <form class="stepup" role="group" aria-label="Confirm it is you" @submit.prevent="emit('confirm')">
    <p class="lead">Confirm it is you to {{ props.action }}.</p>
    <label>
      Password
      <input ref="field" v-model="password" type="password" autocomplete="current-password">
    </label>
    <label v-if="props.mfaEnabled">
      Authenticator code
      <input v-model="totpCode" class="mono" inputmode="numeric" autocomplete="one-time-code" maxlength="6">
    </label>
    <div class="acts">
      <button class="btn primary" type="submit"
              :disabled="props.busy || !stepUpReady(password, totpCode, props.mfaEnabled)">Confirm</button>
      <button class="btn" type="button" :disabled="props.busy" @click="emit('cancel')">Cancel</button>
    </div>
  </form>
</template>

<style scoped>
.stepup { display: flex; flex-direction: column; gap: .5rem; border: 1px solid var(--rule);
          border-radius: 8px; padding: .7rem .8rem; background: var(--plane); }
.lead { margin: 0; font-size: .8rem; color: var(--ink-2); }
label { display: flex; flex-direction: column; gap: .2rem; font-size: .78rem; }
.acts { display: flex; gap: .5rem; }
</style>
