<script lang="ts" setup>
import AuthShell from '@/components/auth/AuthShell.vue';
import { useLoginPageConfig } from '@/login-config';

/**
 * 认证页外壳：所有认证相关路由共用。
 * 具体外观完全由 `useLoginPageConfig()` 解析出的配置决定（见 src/login-config）。
 */
const config = useLoginPageConfig();
</script>

<template>
  <AuthShell :config="config">
    <RouterView />
  </AuthShell>
</template>
