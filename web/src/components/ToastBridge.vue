<script lang="ts" setup>
import { onUnmounted } from 'vue';

import { useMessage } from 'naive-ui';

import { installToast, uninstallToast } from '@/utils/toast';

/**
 * 把 Naive UI 的 message 实例挂到全局 toast（供 store / 请求拦截器使用）。
 * 必须渲染在 NMessageProvider 内部。
 */
const message = useMessage();
installToast({ message });
onUnmounted(() => uninstallToast());
</script>

<template>
  <slot />
</template>
