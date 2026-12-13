<script lang="ts" setup>
import { ref } from 'vue';

import { NInput, NInputGroup, NSelect } from 'naive-ui';

import { countryRegionList } from './country-code';

/** 手机号输入：国家区号下拉 + 号码，输出 +8613800000000 形式 */
withDefaults(defineProps<{ size?: 'large' | 'medium' | 'small' }>(), {
  size: 'medium',
});

const value = defineModel<string>('value', { default: '' });

const countryOptions = countryRegionList.map((item) => ({
  label: `+${item.tel} (${item.short_upper})`,
  value: `+${item.tel}`,
}));

const countryCode = ref('+86');
const phoneNumber = ref('');

function sync() {
  value.value = `${countryCode.value}${phoneNumber.value}`;
}
</script>

<template>
  <NInputGroup>
    <NSelect
      v-model:value="countryCode"
      filterable
      :options="countryOptions"
      :size="size"
      style="width: 190px"
      @update:value="sync"
    />
    <NInput v-model:value="phoneNumber" :size="size" @update:value="sync" />
  </NInputGroup>
</template>
