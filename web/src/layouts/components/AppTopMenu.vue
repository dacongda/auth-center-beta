<script lang="ts" setup>
import { computed } from 'vue';

import { NMenu } from 'naive-ui';

import type { MenuRecord } from '@/types/router';

import { toMenuOptions } from './menu-options';

/** 顶部导航（普通用户布局使用） */
const props = defineProps<{ activeKey: string; menus: MenuRecord[] }>();
const emit = defineEmits<{ select: [path: string] }>();

const options = computed(() => toMenuOptions(props.menus));
</script>

<template>
  <NMenu
    class="app-top-menu"
    mode="horizontal"
    :options="options"
    :value="activeKey"
    @update:value="(key) => emit('select', String(key))"
  />
</template>

<style lang="scss" scoped>
.app-top-menu {
  min-width: 0;
  flex: 1;
}
</style>
