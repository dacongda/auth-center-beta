<script lang="ts" setup>
import type { ConfigFieldDescriptor } from '@/login-config';

import { computed } from 'vue';

import { NColorPicker, NInput, NInputNumber, NSelect, NSwitch } from 'naive-ui';

import { METHOD_LABEL_KEYS } from '@/login-config';
import { t } from '@/locales';
import { themeColor } from '@/utils/color';

/**
 * 按字段描述渲染单个配置控件。
 * 新增配置项时不需要改这个组件：只要 fields.ts 里声明了 kind 就能渲染。
 * 字段描述只存 i18n key，文案在这里翻译（computed 保证切语言即时生效）。
 */
const props = defineProps<{
  field: ConfigFieldDescriptor;
  modelValue: unknown;
}>();

const emit = defineEmits<{ 'update:modelValue': [value: unknown] }>();

function update(value: unknown) {
  emit('update:modelValue', value);
}

/** 数值型字段就地夹取，避免清空或越界把预览打到不可用状态 */
function clampNumber(value: null | number): number {
  const fallback = asNumber.value ?? props.field.min ?? 0;
  const next = typeof value === 'number' ? value : fallback;
  const min = props.field.min ?? -Infinity;
  const max = props.field.max ?? Infinity;
  return Math.min(max, Math.max(min, next));
}

const asNumber = computed(() => {
  const value = props.modelValue;
  return typeof value === 'number' ? value : null;
});

const asString = computed(() => (typeof props.modelValue === 'string' ? props.modelValue : ''));

const asBoolean = computed(() => Boolean(props.modelValue));

/** 当前值无法被取色器解析时（例如空串、var(--x)），取色器退回主色显示 */
const pickerValue = computed(() => themeColor(asString.value) ?? '#1890ff');

/** 下拉选项：labelKey → 当前语言的译文 */
const selectOptions = computed(() =>
  (props.field.options ?? []).map((item) => ({ label: t(item.labelKey), value: item.value })),
);

/** 顺序选择：用下标定位，避免数组值无法与选项 === 比较 */
const orderIndex = computed(() => {
  const options = props.field.arrayOptions ?? [];
  const current = JSON.stringify(props.modelValue ?? []);
  const index = options.findIndex((item) => JSON.stringify(item.value) === current);
  return index >= 0 ? index : null;
});

/**
 * 方式顺序选项：labelKey 是 `{m1} → {m2} → {m3}` 模板，
 * 用 methods.* 的译文按顺序逐段填充。
 */
const orderOptions = computed(() =>
  (props.field.arrayOptions ?? []).map((item, index) => {
    const named: Record<string, string> = {};
    item.value.forEach((method, slot) => {
      named[`m${slot + 1}`] = t(METHOD_LABEL_KEYS[method]);
    });
    return { label: t(item.labelKey, named), value: index };
  }),
);

function onOrderChange(index: number | null) {
  const options = props.field.arrayOptions ?? [];
  update(options[index ?? 0]?.value ?? []);
}
</script>

<template>
  <NSwitch
    v-if="field.kind === 'switch'"
    :value="asBoolean"
    @update:value="(value) => update(value)"
  />

  <NInputNumber
    v-else-if="field.kind === 'number'"
    :max="field.max"
    :min="field.min"
    :show-button="false"
    :step="field.step ?? 1"
    :value="asNumber"
    @update:value="(value) => update(clampNumber(value))"
  >
    <template v-if="field.unit" #suffix>{{ field.unit }}</template>
  </NInputNumber>

  <div v-else-if="field.kind === 'color'" class="cfg-color">
    <NColorPicker
      :modes="['hsl', 'rgb', 'hex']"
      :show-alpha="true"
      :value="pickerValue"
      @update:value="(value) => update(value)"
    />
    <NInput
      :value="asString"
      :placeholder="t('loginConfig.editor.colorPlaceholder')"
      @update:value="(value) => update(value)"
    />
  </div>

  <NSelect
    v-else-if="field.kind === 'select'"
    :options="selectOptions"
    :value="(modelValue as string)"
    @update:value="(value) => update(value)"
  />

  <NSelect
    v-else-if="field.kind === 'array-select'"
    :options="orderOptions"
    :value="orderIndex"
    @update:value="onOrderChange"
  />

  <NInput
    v-else-if="field.kind === 'textarea'"
    :rows="3"
    :value="asString"
    type="textarea"
    @update:value="(value) => update(value)"
  />

  <NInput
    v-else
    :value="asString"
    @update:value="(value) => update(value)"
  />
</template>

<style lang="scss" scoped>
.cfg-color {
  display: flex;
  align-items: center;
  gap: 8px;

  :deep(.n-color-picker) {
    flex-shrink: 0;
    width: 40px;
  }
}

/* 数字框占满列宽，避免步进按钮把数值挤掉 */
:deep(.n-input-number) {
  width: 100%;
}
</style>
