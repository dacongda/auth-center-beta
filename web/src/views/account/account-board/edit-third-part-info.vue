<script lang="ts" setup>
import type { ApplicationDetail, Provider } from '@/types/models';

import { computed, onMounted, ref } from 'vue';

import {
  NAvatar,
  NButton,
  NEmpty,
  NFlex,
  NH2,
  NList,
  NListItem,
  NPopconfirm,
  useMessage,
} from 'naive-ui';

import { myThirdPartBindApi, unBindThirdPartApi } from '@/api';
import { t } from '@/locales';
import { useAuthStore } from '@/stores/auth';

defineOptions({ name: 'EditThirdPartInfo' });

/**
 * 第三方登录绑定：列出当前登录应用配置的 Auth 提供商，
 * 已绑定的可解绑，未绑定的走与登录页相同的第三方跳转（type=bind）。
 *
 * 展示结构对齐旧版（ui/apps/web-naive）：NFlex + NH2 + NList（含 NEmpty 空态）。
 */
const props = defineProps<{
  application: ApplicationDetail | null;
  groupName: string;
}>();

/** myThirdPartBindApi 返回 Record<string, unknown>[]，这里收敛成页面实际用到的字段 */
interface ThirdPartBinding {
  providerName: string;
  thirdPartId?: string;
  thirdPartName?: string;
  userId: string;
}

const message = useMessage();
const authStore = useAuthStore();

const bindings = ref<null | ThirdPartBinding[]>(null);
const loadingBindings = ref(true);

const authProviders = computed<Provider[]>(() =>
  (props.application?.providers ?? []).filter((item) => item.type === 'Auth'),
);

function toText(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

function mapBinding(raw: Record<string, unknown>): ThirdPartBinding {
  const thirdPartId = toText(raw.thirdPartId);
  const thirdPartName = toText(raw.thirdPartName);
  return {
    providerName: toText(raw.providerName),
    thirdPartId: thirdPartId || undefined,
    thirdPartName: thirdPartName || undefined,
    userId: toText(raw.userId),
  };
}

function findBinding(provider: Provider): ThirdPartBinding | undefined {
  return bindings.value?.find((item) => item.providerName === provider.name);
}

function bindingLabel(provider: Provider): string {
  if (loadingBindings.value) return t('common.loading');
  if (!bindings.value) return t('common.unknown');
  const binding = findBinding(provider);
  if (!binding) return t('account.thirdParty.unbound');
  return binding.thirdPartName?.trim() || t('account.thirdParty.bound');
}

async function loadBindings(): Promise<void> {
  loadingBindings.value = true;
  try {
    const list = (await myThirdPartBindApi()) ?? [];
    bindings.value = list.map(mapBinding);
  } catch {
    // 未获取到绑定状态时，不要把已有的绑定误报成「未绑定」。
    bindings.value = null;
  } finally {
    loadingBindings.value = false;
  }
}

/** 绑定：复用登录页的第三方跳转，callbackState.type = 'bind'，回跳后回到本页 */
async function handleBind(provider: Provider) {
  if (!props.application) {
    message.error(t('account.thirdParty.unavailable'));
    return;
  }
  const providerItem = (props.application.providerItems ?? []).find(
    (item) => item.providerId === provider.id,
  );
  try {
    await authStore.thirdPartRedirect(provider, providerItem, {
      applicationId: props.application.id,
      applicationName: props.application.name,
      groupName: props.groupName,
      providerName: provider.name,
      type: 'bind',
    });
  } catch {
    // 跳转前的请求失败由请求层统一提示
  }
}

async function handleUnbind(provider: Provider) {
  const binding = findBinding(provider);
  if (!binding) return;
  try {
    const result = await unBindThirdPartApi({
      providerName: binding.providerName,
      userId: binding.userId,
    });
    message.success(t('account.thirdParty.unbindSuccess'));
    // 后端解绑会吊销全部会话并要求重新登录；此时不能再请求其它接口（会 401）
    if (result?.requireReLogin) {
      await authStore.logoutLocal(false);
      return;
    }
  } catch {
    message.error(t('account.thirdParty.unbindFailed'));
    return;
  }
  // 解绑成功且无需重新登录：刷新绑定列表（刷新失败不影响已完成的解绑）
  await loadBindings();
}

onMounted(() => {
  void loadBindings();
});
</script>

<template>
  <NFlex class="m-6 third-part" vertical :size="18">
    <NH2>{{ t('account.thirdParty.title') }}</NH2>
    <NList bordered size="small">
      <NEmpty
        v-if="authProviders.length === 0"
        class="third-part__empty"
        :description="t('account.thirdParty.empty')"
      />
      <NListItem v-for="item in authProviders" :key="item.id">
        <template #prefix>
          <NAvatar :size="40" :src="item.faviconUrl || undefined">
            {{ (item.displayName || item.name).slice(0, 1) }}
          </NAvatar>
        </template>
        <div class="third-part__info">
          <span class="third-part__name">{{ item.displayName || item.name }}</span>
          <span class="third-part__bind">{{ bindingLabel(item) }}</span>
        </div>
        <template #suffix>
          <NPopconfirm v-if="findBinding(item)" @positive-click="handleUnbind(item)">
            <template #trigger>
              <NButton secondary size="small" type="error">
                {{ t('account.thirdParty.unbind') }}
              </NButton>
            </template>
            {{ t('account.thirdParty.unbindConfirm') }}
          </NPopconfirm>
          <NButton
            v-else
            :disabled="!bindings || !groupName"
            secondary
            size="small"
            type="success"
            @click="handleBind(item)"
          >
            {{ t('account.thirdParty.bind') }}
          </NButton>
        </template>
      </NListItem>
    </NList>
  </NFlex>
</template>

<style lang="scss" scoped>
.third-part {
  :deep(.n-h2) {
    margin: 0;
  }
}

.third-part__empty {
  padding: 16px 0;
}

.third-part__info {
  display: flex;
  min-width: 0;
  align-items: center;
  gap: 10px;
}

.third-part__name {
  color: var(--app-text);
  font-size: 13px;
  font-weight: 600;
}

.third-part__bind {
  color: var(--app-text-muted);
  font-size: 12px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
