<script lang="ts" setup>
import type { UserSession } from '@/types/models';

import { onMounted, ref } from 'vue';

import {
  NAvatar,
  NButton,
  NCard,
  NEmpty,
  NFlex,
  NH2,
  NIcon,
  NPopconfirm,
  NTag,
  useMessage,
} from 'naive-ui';

import { getMySessionListApi, revokeTokenApi } from '@/api';
import AppIcon from '@/components/AppIcon.vue';
import { t } from '@/locales';
import { useAccessStore } from '@/stores/access';

defineOptions({ name: 'SessionManagement' });

/**
 * 会话管理：列出当前用户的登录会话，支持撤销其他会话。
 * 展示结构对齐旧版（ui/apps/web-naive）：NFlex + NH2 + 每个会话一张 NCard/NThing。
 */
const message = useMessage();
const accessStore = useAccessStore();

const sessionList = ref<UserSession[]>([]);

function isCurrentSession(session: UserSession): boolean {
  return Boolean(accessStore.accessToken) && session.sessionId === accessStore.accessToken;
}

function isExpired(session: UserSession): boolean {
  if (!session.expiredAt) return false;
  return new Date(session.expiredAt).getTime() < Date.now();
}

function expiredAtText(session: UserSession): string {
  if (!session.expiredAt) return '-';
  return new Date(session.expiredAt).toLocaleString();
}

async function loadSessions(): Promise<void> {
  try {
    sessionList.value = (await getMySessionListApi()) ?? [];
  } catch {
    // 请求层已统一提示错误
  }
}

async function handleRevoke(session: UserSession) {
  try {
    await revokeTokenApi({ sessionId: session.sessionId });
    message.success(t('account.sessions.revokeSuccess'));
    await loadSessions();
  } catch {
    message.error(t('account.sessions.revokeFailed'));
  }
}

onMounted(() => {
  void loadSessions();
});
</script>

<template>
  <NFlex class="m-6 session-list" vertical :size="14">
    <NH2>{{ t('account.sessions.title') }}</NH2>

    <NEmpty
      v-if="sessionList.length === 0"
      class="session-list__empty"
      :description="t('account.sessions.empty')"
    />

    <NCard v-for="session in sessionList" :key="session.sessionId" size="small">
      <div class="session">
        <NAvatar class="session__icon" :size="36">
          <NIcon :size="18">
            <AppIcon icon="monitor" :size="18" />
          </NIcon>
        </NAvatar>

        <div class="session__main">
          <div class="session__title">
            <span class="session__id">{{ session.sessionId }}</span>
            <NTag v-if="isCurrentSession(session)" :bordered="false" size="small" type="success">
              {{ t('account.sessions.current') }}
            </NTag>
            <NTag v-if="isExpired(session)" :bordered="false" size="small">
              {{ t('account.sessions.expired') }}
            </NTag>
          </div>

          <div class="session__meta">
            <span class="session__meta-item">
              <span class="session__meta-label">IP</span>
              {{ session.loginIp || '-' }}
            </span>
            <span class="session__meta-item">
              <span class="session__meta-label">{{ t('account.sessions.loginApplication') }}</span>
              {{ session.loginApplication || '-' }}
            </span>
            <span v-if="session.loginVia" class="session__meta-item">
              <span class="session__meta-label">{{ t('account.sessions.loginVia') }}</span>
              {{ session.loginVia }}
            </span>
            <span class="session__meta-item">
              <span class="session__meta-label">{{ t('account.sessions.expiresAt') }}</span>
              {{ expiredAtText(session) }}
            </span>
          </div>
        </div>

        <NPopconfirm v-if="!isCurrentSession(session)" @positive-click="handleRevoke(session)">
          <template #trigger>
            <NButton secondary size="small" type="error">
              {{ t('account.sessions.revoke') }}
            </NButton>
          </template>
          {{ t('account.sessions.revokeConfirm') }}
        </NPopconfirm>
      </div>
    </NCard>
  </NFlex>
</template>

<style lang="scss" scoped>
.session-list {
  :deep(.n-h2) {
    margin: 0;
  }
}

.session-list__empty {
  padding: 16px 0;
}

/* 会话卡片：头像 + 主体 + 右侧操作，主体内 id / 标签一行、元信息一行 */
.session {
  display: flex;
  align-items: flex-start;
  gap: 12px;
}

.session__icon {
  flex: 0 0 auto;
}

.session__main {
  display: flex;
  min-width: 0;
  flex: 1;
  flex-direction: column;
  gap: 6px;
}

.session__title {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.session__id {
  color: var(--app-text);
  font-family: ui-monospace, sfmono-regular, menlo, monospace;
  font-size: 13px;
  font-weight: 600;
  word-break: break-all;
}

.session__meta {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 18px;
}

.session__meta-item {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  color: var(--app-text);
  font-size: 12px;
}

.session__meta-label {
  color: var(--app-text-muted);
}
</style>
