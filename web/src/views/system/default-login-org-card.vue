<script lang="ts" setup>
import type { DefaultLoginOrganizationOption, DefaultLoginOrganizationSetting } from '@/api';

import { computed, ref } from 'vue';

import { NAlert, NButton, NCard, NFormItem, NSelect, NSpace, NTag } from 'naive-ui';

import { getDefaultLoginOrganizationApi, updateDefaultLoginOrganizationApi } from '@/api';
import { t } from '@/locales';
import { toast } from '@/utils/toast';

/**
 * 平台级默认登录组织设置：裸访问 /auth/login 时使用。
 * 仅平台管理员可见（路由与接口均限制 PlatformPolicy）。
 */
defineOptions({ name: 'DefaultLoginOrganizationCard' });

const setting = ref<DefaultLoginOrganizationSetting | null>(null);
const selected = ref<null | number>(null);
const loading = ref(false);
const saving = ref(false);
const failed = ref(false);
const USER_CHOICE = 0;

const eligibleRootCount = computed(() => (setting.value?.options ?? []).filter(option => option.eligible).length);
const options = computed(() => [
  {
    label: t('system.defaultLogin.userChoice'),
    value: USER_CHOICE,
    disabled: eligibleRootCount.value < 2,
  },
  ...(setting.value?.options ?? []).map(option => ({
    label: optionLabel(option),
    value: option.id,
    disabled: !option.eligible && option.id !== setting.value?.configuredGroupId,
  })),
]);

const builtIn = computed(() => setting.value?.options.find(option => option.isBuiltIn) ?? null);
const builtInId = computed(() => builtIn.value?.id ?? null);
const multipleOrganizations = computed(() => (setting.value?.options.length ?? 0) > 1);
const selectedIsUserChoice = computed(() => selected.value === USER_CHOICE);
const selectedIsBuiltIn = computed(() => selected.value != null && selected.value === builtInId.value);
const savedIsBuiltIn = computed(() => !!setting.value && !setting.value.userChoice && setting.value.configuredGroupId == null);
const savedKey = computed(() => {
  if (!setting.value) return null;
  if (setting.value.userChoice) return 'choose';
  return setting.value.configuredGroupId ?? 'built-in';
});
const selectedKey = computed(() => selectedIsUserChoice.value
  ? 'choose'
  : selectedIsBuiltIn.value ? 'built-in' : selected.value);
const dirty = computed(() => {
  if (!setting.value) return false;
  return selectedKey.value !== savedKey.value;
});
const selectedEligible = computed(() => selectedIsBuiltIn.value || selectedIsUserChoice.value
  || (setting.value?.options ?? []).some(option => option.id === selected.value && option.eligible));
const canSave = computed(() => !!setting.value && multipleOrganizations.value && dirty.value
  && selectedEligible.value && !loading.value && !saving.value);
const canRestore = computed(() => !!setting.value && !savedIsBuiltIn.value && !loading.value && !saving.value);
const effectiveLabel = computed(() => {
  if (setting.value?.userChoice) return t('system.defaultLogin.userChoice');
  const current = setting.value?.effectiveGroupId != null
    ? setting.value.options.find(option => option.id === setting.value?.effectiveGroupId)
    : null;
  if (current) return labelOf(current);
  return setting.value?.effectiveGroupDisplayName || setting.value?.effectiveGroupName || '-';
});
const effectiveIsBuiltIn = computed(() => setting.value?.effectiveGroupName === builtIn.value?.name
  || (setting.value?.effectiveGroupId != null && setting.value.effectiveGroupId === builtInId.value));
const showBuiltInHint = computed(() =>
  (!selectedIsBuiltIn.value && selectedEligible.value) || !effectiveIsBuiltIn.value);
const builtInLoginUrl = computed(() => `${window.location.origin}/auth/login/built-in`);

function labelOf(option: DefaultLoginOrganizationOption) {
  return option.displayName && option.displayName !== option.name
    ? `${option.displayName} (${option.name})`
    : option.name;
}

function optionLabel(option: DefaultLoginOrganizationOption) {
  const base = labelOf(option);
  if (option.isBuiltIn) return `${base} · ${t('system.defaultLogin.builtIn')}`;
  return option.eligible ? base : `${base} · ${t('system.defaultLogin.ineligible')}`;
}

function apply(next: DefaultLoginOrganizationSetting) {
  setting.value = next;
  const known = next.configuredGroupId != null
    && next.options.some(option => option.id === next.configuredGroupId);
  selected.value = next.userChoice
    ? USER_CHOICE
    : known ? next.configuredGroupId : (next.options.find(option => option.isBuiltIn)?.id ?? null);
}

async function load() {
  loading.value = true;
  failed.value = false;
  try {
    apply(await getDefaultLoginOrganizationApi());
  } catch {
    setting.value = null;
    failed.value = true;
  } finally {
    loading.value = false;
  }
}

async function saveValue(groupId: null | number, userChoice = false) {
  if (saving.value || loading.value) return;
  saving.value = true;
  try {
    apply(await updateDefaultLoginOrganizationApi(groupId, userChoice));
    toast.success(t('common.success'));
  } catch {
    // 请求层已提示错误；保留当前草稿，允许重试。
  } finally {
    saving.value = false;
  }
}

function save() {
  if (!canSave.value) return;
  if (selectedIsUserChoice.value) void saveValue(null, true);
  else void saveValue(selectedIsBuiltIn.value ? null : selected.value);
}

function restoreDefault() {
  if (!canRestore.value) return;
  void saveValue(null, false);
}

async function copyBuiltInUrl() {
  try {
    await navigator.clipboard.writeText(builtInLoginUrl.value);
    toast.success(t('system.defaultLogin.copied'));
  } catch {
    // 浏览器未授予剪贴板权限时，地址仍显示在页面中。
  }
}

defineExpose({ load });
</script>

<template>
  <NCard :title="t('system.defaultLogin.title')">
    <NSpace vertical :size="12">
      <p class="default-login__desc">{{ t('system.defaultLogin.description') }}</p>

      <NAlert v-if="failed" type="error">
        {{ t('system.defaultLogin.loadFailed') }}
        <NButton text type="primary" @click="load">{{ t('common.refresh') }}</NButton>
      </NAlert>

      <template v-else>
        <NAlert v-if="setting?.fallbackToBuiltIn" type="warning">
          {{ t('system.defaultLogin.fallback') }}
        </NAlert>

        <NAlert v-if="setting && !multipleOrganizations" type="info">
          {{ t('system.defaultLogin.single') }}
        </NAlert>

        <NFormItem :label="t('system.defaultLogin.label')" label-placement="top" :show-feedback="false">
          <NSelect
            v-model:value="selected"
            class="default-login__select"
            :disabled="loading || saving || !multipleOrganizations"
            :loading="loading"
            :options="options"
            :placeholder="t('system.defaultLogin.placeholder')"
          />
        </NFormItem>

        <NSpace align="center" :wrap="true">
          <span>{{ t('system.defaultLogin.effective', { name: effectiveLabel }) }}</span>
          <NTag v-if="effectiveIsBuiltIn" size="small">{{ t('system.defaultLogin.builtIn') }}</NTag>
        </NSpace>

        <NAlert v-if="showBuiltInHint" type="info">
          <NSpace vertical :size="8">
            <span>{{ t('system.defaultLogin.builtInHint') }}</span>
            <NSpace align="center" :wrap="true">
              <code class="default-login__url">{{ builtInLoginUrl }}</code>
              <NButton size="small" @click="copyBuiltInUrl">{{ t('system.defaultLogin.copy') }}</NButton>
            </NSpace>
          </NSpace>
        </NAlert>

        <NSpace>
          <NButton type="primary" :disabled="!canSave" :loading="saving" @click="save">
            {{ t('common.save') }}
          </NButton>
          <NButton secondary :disabled="!canRestore" @click="restoreDefault">
            {{ t('system.defaultLogin.restore') }}
          </NButton>
        </NSpace>
      </template>
    </NSpace>
  </NCard>
</template>

<style scoped>
.default-login__desc {
  margin: 0;
  color: var(--app-text-muted);
  font-size: 12px;
}

.default-login__url {
  padding: 2px 6px;
  border-radius: 4px;
  background: var(--app-bg-soft, rgba(128, 128, 128, 0.12));
  font-size: 12px;
  word-break: break-all;
}
</style>
