<script lang="ts" setup>
import { computed, onMounted, ref } from 'vue';
import { useRouter } from 'vue-router';
import { storeToRefs } from 'pinia';
import { NAlert, NButton, NCard, NFormItem, NInput, NModal, NSpace, NSwitch, NTag } from 'naive-ui';

import AppPage from '@/components/AppPage.vue';
import { t } from '@/locales';
import { useFeaturesStore } from '@/stores/features';
import { toast } from '@/utils/toast';

import DefaultLoginOrgCard from './default-login-org-card.vue';

const features = useFeaturesStore();
const router = useRouter();
const { payment } = storeToRefs(features);
const defaultLoginCard = ref<InstanceType<typeof DefaultLoginOrgCard> | null>(null);
const steps = computed(() => [
  { label: t('system.passwordStep'), done: payment.value?.passwordReady, action: t('system.changePassword'),
    route: { name: 'EditAccount', params: { path: 'SafeInfo' } } },
  { label: t('system.totpStep'), done: payment.value?.totpReady, action: t('system.setupTotp'),
    route: { name: 'EnableMfa', params: { mfaType: 'TOTP' } } },
]);
const completed = computed(() => steps.value.filter(step => step.done).length);
const busy = ref(false);
const confirming = ref(false);
const reason = ref('');
const totp = ref('');
const editable = computed(() => payment.value?.canChange && (payment.value.installed || payment.value.enabled));
const valid = computed(() => editable.value && reason.value.trim() && /^\d{6}$/.test(totp.value));
const action = computed(() => payment.value?.enabled ? t('system.disable') : t('system.enable'));

async function load() {
  busy.value = true;
  await Promise.all([features.refresh(undefined, true), defaultLoginCard.value?.load()]);
  busy.value = false;
}

function close() {
  confirming.value = false;
  reason.value = '';
  totp.value = '';
}

async function save() {
  if (!payment.value || !valid.value || busy.value) return;
  const { enabled, version } = payment.value;
  busy.value = true;
  const updated = await features.refresh({ enabled: !enabled, version, reason: reason.value.trim(), totp: totp.value });
  close();
  if (updated) toast.success(t('common.success'));
  // 并发冲突或结果不明时以服务端为准，不自动重试写入。
  if (!updated?.enabled) await features.refresh(undefined, true);
  busy.value = false;
}

onMounted(load);
</script>

<template>
  <AppPage :title="t('menu.system')" :description="t('system.description')">
    <template #extra>
      <NButton :loading="busy" @click="load">{{ t('common.refresh') }}</NButton>
    </template>
    <div class="system-cards">
    <DefaultLoginOrgCard ref="defaultLoginCard" />
    <NCard :title="t('menu.payment')">
      <template #header-extra>
        <NSpace align="center">
          <NTag type="warning" size="small">
            {{ t('payment.experimental') }} · {{ t('payment.experimentalVersion') }}
          </NTag>
          <NSwitch
            :aria-label="t('menu.payment')" :value="payment?.enabled ?? false" :disabled="busy || !editable"
            @update:value="confirming = true"
          />
        </NSpace>
      </template>
      <NSpace v-if="payment" vertical :size="12">
        <NAlert type="warning" :bordered="false">{{ t('payment.experimentalNotice') }}</NAlert>
        <NSpace align="center">
          <NTag :type="payment.enabled ? 'success' : 'default'">
            {{ payment.enabled ? t('common.enabled') : t('common.disabled') }}
          </NTag>
          <span>{{ payment.installed ? t('system.installed') : t('system.missing') }}</span>
          <NTag v-if="payment.installed" :type="payment.online ? 'success' : 'warning'" role="status">
            {{ payment.online === undefined ? t('system.unchecked') : payment.online ? t('system.online') : t('system.offline') }}
          </NTag>
          <span>{{ t('system.version', { version: payment.version }) }}</span>
        </NSpace>
        <NCard size="small" :title="t('system.progress', { completed, total: steps.length })">
          <NSpace v-for="step in steps" :key="step.label" align="center" justify="space-between" class="security-step">
            <NSpace align="center">
              <NTag size="small" :type="step.done ? 'success' : 'warning'">
                {{ step.done ? t('system.done') : t('system.todo') }}
              </NTag>
              <span>{{ step.label }}</span>
            </NSpace>
            <NButton v-if="!step.done" text type="primary" @click="router.push(step.route)">{{ step.action }}</NButton>
          </NSpace>
        </NCard>
        <NAlert v-if="!payment.installed" type="info">{{ t('system.install') }}</NAlert>
        <NAlert v-else-if="payment.enabled && !payment.ready" type="warning">{{ t('system.start') }}</NAlert>
        <NAlert v-else-if="!payment.enabled && payment.online" type="info">{{ t('system.stop') }}</NAlert>
      </NSpace>
      <NAlert v-else-if="!busy" type="error">{{ t('system.unavailable') }}</NAlert>
    </NCard>
    </div>

    <NModal
      :show="confirming" preset="card" :title="action" style="width: min(440px, 94vw)"
      :closable="!busy" :close-on-esc="!busy" :mask-closable="false" @update:show="close"
    >
      <NFormItem :label="t('system.reason')" required>
        <NInput v-model:value="reason" type="textarea" :maxlength="200" show-count :disabled="busy" />
      </NFormItem>
      <NFormItem :label="t('system.totp')" required>
        <NInput
          v-model:value="totp" :maxlength="6" :disabled="busy"
          :input-props="{ inputmode: 'numeric', autocomplete: 'one-time-code' }"
        />
      </NFormItem>
      <template #footer>
        <NSpace justify="end">
          <NButton :disabled="busy" @click="close">{{ t('common.cancel') }}</NButton>
          <NButton type="primary" :disabled="!valid" :loading="busy" @click="save">{{ action }}</NButton>
        </NSpace>
      </template>
    </NModal>
  </AppPage>
</template>

<style scoped>
.system-cards {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.security-step + .security-step { margin-top: 12px; }
</style>
