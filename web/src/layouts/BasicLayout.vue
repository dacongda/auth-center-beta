<script lang="ts" setup>
import { computed, onMounted, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import { NButton } from 'naive-ui';

import AppIcon from '@/components/AppIcon.vue';
import { findActiveMenuKey, useMenu } from '@/composables/use-menu';
import { useFeaturesStore } from '@/stores/features';
import { usePreferencesStore } from '@/stores/preferences';
import { useUserStore } from '@/stores/user';

import AppBreadcrumb from './components/AppBreadcrumb.vue';
import AppLocaleSwitch from './components/AppLocaleSwitch.vue';
import AppLogo from './components/AppLogo.vue';
import AppSidebar from './components/AppSidebar.vue';
import AppThemeSwitch from './components/AppThemeSwitch.vue';
import AppTopMenu from './components/AppTopMenu.vue';
import AppUserDropdown from './components/AppUserDropdown.vue';

/**
 * 主布局：按角色切换
 * - admin → sidebar-nav（左侧菜单）
 * - user  → header-nav（顶部菜单）
 * 布局偏好由 auth store 在登录/拉取用户信息时写入。
 */
const { menus } = useMenu();
const preferences = usePreferencesStore();
const route = useRoute();
const router = useRouter();

// 仅在控制台根据提示异步发现入口；不阻塞登录、协议跳转或工作台。
onMounted(() => {
  const user = useUserStore();
  if (user.isPlatformAdmin && user.userInfo?.paymentEnabled === true
    && !['SystemFeatures', 'Payment', 'Forbidden'].includes(String(route.name))) {
    void useFeaturesStore().refresh();
  }
});

const collapsed = ref(false);
const isSidebar = computed(() => preferences.state.app.layout === 'sidebar-nav');

const activeKey = computed(() =>
  findActiveMenuKey(menus.value, route.path, route.meta?.activeMenu),
);

async function onSelect(path: string) {
  if (path && path !== route.path) {
    await router.push({ path, force: path.startsWith('/payment/') });
  }
}
</script>

<template>
  <div class="app-shell">
    <AppSidebar
      v-if="isSidebar"
      :active-key="activeKey"
      :collapsed="collapsed"
      :menus="menus"
      @select="onSelect"
    >
      <template #brand>
        <AppLogo :collapsed="collapsed" :height="26" />
      </template>
    </AppSidebar>

    <div class="app-shell__main">
      <header class="app-header">
        <div class="app-header__left">
          <NButton
            v-if="isSidebar"
            quaternary
            circle
            size="small"
            @click="collapsed = !collapsed"
          >
            <template #icon>
              <AppIcon icon="menu" :size="17" />
            </template>
          </NButton>
          <template v-else>
            <AppLogo :height="24" />
            <AppTopMenu :active-key="activeKey" :menus="menus" @select="onSelect" />
          </template>
        </div>

        <div class="app-header__right">
          <AppThemeSwitch />
          <AppLocaleSwitch />
          <AppUserDropdown />
        </div>
      </header>

      <div v-if="route.meta?.title" class="app-breadcrumb-bar">
        <AppBreadcrumb />
      </div>

      <main class="app-shell__content">
        <RouterView v-slot="{ Component }">
          <Transition mode="out-in" name="fade-slide">
            <component :is="Component" />
          </Transition>
        </RouterView>
      </main>
    </div>
  </div>
</template>

<style lang="scss" scoped>
.app-header {
  display: flex;
  height: 52px;
  flex-shrink: 0;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 0 16px;
  border-bottom: 1px solid var(--app-border);
  background-color: var(--app-header-bg);
}

.app-header__left {
  display: flex;
  min-width: 0;
  flex: 1;
  align-items: center;
  gap: 8px;
}

.app-header__right {
  display: flex;
  flex-shrink: 0;
  align-items: center;
  gap: 6px;
}

.app-breadcrumb-bar {
  display: flex;
  height: 34px;
  flex-shrink: 0;
  align-items: center;
  padding: 0 16px;
  border-bottom: 1px solid var(--app-border);
  background-color: var(--app-card-bg);
}
</style>
