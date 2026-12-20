<script lang="ts" setup>
import { computed } from 'vue';
import { useRoute } from 'vue-router';

import { t } from '@/locales';

const route = useRoute();
// 收银台/结果页可能属于应用定义订单，不再提供指向公共商品列表的入口，避免泄露其它应用商品。
const showProductLink = computed(() => !['PayCheckout', 'PayResult'].includes(String(route.name)));
</script>

<template>
  <div class="pay-layout">
    <header class="pay-layout__header">
      <RouterLink v-if="showProductLink" class="pay-layout__brand" :to="{ name: 'PayProducts' }">
        {{ t('pay.title') }}
      </RouterLink>
      <span v-else class="pay-layout__brand">{{ t('pay.title') }}</span>
    </header>
    <main class="pay-layout__main">
      <RouterView />
    </main>
  </div>
</template>

<style lang="scss" scoped>
.pay-layout {
  min-height: 100vh;
  color: var(--app-text);
  background: var(--app-bg);
}

.pay-layout__header {
  display: flex;
  align-items: center;
  height: 56px;
  padding: 0 20px;
  background: var(--app-card-bg);
  border-bottom: 1px solid var(--app-border);
}

.pay-layout__brand {
  font-size: 16px;
  font-weight: 600;
}

.pay-layout__main {
  width: min(760px, 100%);
  margin: 0 auto;
  padding: 24px 16px 48px;
}
</style>
