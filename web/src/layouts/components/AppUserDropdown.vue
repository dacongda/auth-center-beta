<script lang="ts" setup>
import { computed, h } from 'vue';
import { useRouter } from 'vue-router';

import { NAvatar, NDropdown } from 'naive-ui';

import AppIcon from '@/components/AppIcon.vue';
import { t } from '@/locales';
import { useAuthStore } from '@/stores/auth';
import { useUserStore } from '@/stores/user';

/** 右上角用户菜单：账户设置 / 退出登录 */
const router = useRouter();
const userStore = useUserStore();
const authStore = useAuthStore();

const options = computed(() => [
  {
    icon: () => h(AppIcon, { icon: 'account', size: 16 }),
    key: 'account',
    label: t('ui.userCenter'),
  },
  { key: 'divider', type: 'divider' as const },
  {
    icon: () => h(AppIcon, { icon: 'logout', size: 16 }),
    key: 'logout',
    label: t('auth.logout'),
  },
]);

async function onSelect(key: string) {
  if (key === 'account') {
    await router.push('/account/editAccount/BasicInfo');
    return;
  }
  if (key === 'logout') {
    await authStore.logout(false);
  }
}
</script>

<template>
  <NDropdown :options="options" trigger="click" @select="onSelect">
    <button class="app-user" type="button">
      <NAvatar round :size="26" :src="userStore.avatar" />
      <span class="app-user__name">{{ userStore.displayName }}</span>
      <AppIcon class="app-user__arrow" icon="chevron-down" :size="14" />
    </button>
  </NDropdown>
</template>

<style lang="scss" scoped>
.app-user {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 4px 8px;
  border: none;
  border-radius: 6px;
  background: transparent;
  color: var(--app-text);
  cursor: pointer;
  font: inherit;
  transition: background-color 0.15s ease;

  &:hover {
    background-color: var(--app-hover-bg);
  }
}

.app-user__name {
  max-width: 140px;
  overflow: hidden;
  font-size: 13px;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.app-user__arrow {
  color: var(--app-text-muted);
}
</style>
