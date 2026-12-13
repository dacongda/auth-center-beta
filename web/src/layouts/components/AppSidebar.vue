<script lang="ts" setup>
import { computed } from 'vue';

import { NMenu, NScrollbar } from 'naive-ui';

import type { MenuRecord } from '@/types/router';

import { toMenuOptions } from './menu-options';

/** 侧边导航栏 */
const props = withDefaults(
  defineProps<{
    activeKey: string;
    collapsed?: boolean;
    menus: MenuRecord[];
  }>(),
  { collapsed: false },
);

const emit = defineEmits<{ select: [path: string] }>();

const options = computed(() => toMenuOptions(props.menus));
</script>

<template>
  <aside class="app-sidebar" :class="{ 'app-sidebar--collapsed': collapsed }">
    <div class="app-sidebar__brand">
      <slot name="brand" />
    </div>

    <NScrollbar class="app-sidebar__body">
      <NMenu
        :collapsed="collapsed"
        :collapsed-icon-size="20"
        :collapsed-width="64"
        :options="options"
        :value="activeKey"
        @update:value="(key) => emit('select', String(key))"
      />
    </NScrollbar>
  </aside>
</template>

<style lang="scss" scoped>
.app-sidebar {
  display: flex;
  width: 224px;
  flex-shrink: 0;
  flex-direction: column;
  border-right: 1px solid var(--app-border);
  background-color: var(--app-sidebar-bg);
  transition: width 0.18s ease;
}

.app-sidebar--collapsed {
  width: 64px;
}

.app-sidebar__brand {
  display: flex;
  height: 52px;
  flex-shrink: 0;
  // 品牌 Logo 居中（展开/收起一致）
  justify-content: center;
  align-items: center;
  padding: 0 16px;
  overflow: hidden;
  border-bottom: 1px solid var(--app-border);
}

.app-sidebar--collapsed .app-sidebar__brand {
  justify-content: center;
  padding: 0;
}

.app-sidebar__body {
  min-height: 0;
  flex: 1;
  padding: 8px 6px;
}
</style>
