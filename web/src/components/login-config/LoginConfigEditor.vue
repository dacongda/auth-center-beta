<script lang="ts" setup>
import type { LoginConfig } from '@/login-config';
import type { ApplicationDetail } from '@/types/models';

import { computed, ref } from 'vue';

import {
  NAlert,
  NButton,
  NModal,
  NRadioButton,
  NRadioGroup,
  NSelect,
  NSlider,
  NSpace,
  NTabPane,
  NTabs,
  useMessage,
} from 'naive-ui';

import AuthShell from '@/components/auth/AuthShell.vue';
import ConfigFieldControl from '@/components/config/ConfigFieldControl.vue';
import {
  CONFIG_GROUPS,
  MAX_APPEARANCE_LENGTH,
  applicationConfigKey,
  getByPath,
  isPlainObject,
  isSafeConfigKey,
  loginConfigToApplicationFields,
  mergeDeep,
  normalizeLoginConfig,
  parseLoginConfigPatch,
  setByPath,
} from '@/login-config';
import { t } from '@/locales';
import Login from '@/views/_core/authentication/login.vue';
import Register from '@/views/_core/authentication/register.vue';

defineOptions({ name: 'LoginConfigEditor' });

/**
 * 登录页外观编辑器（逐应用）。
 *
 * 嵌入在「应用编辑 → 主题与个性化」里：左侧分组表单由 `fields.ts` 的描述驱动，
 * 右侧是真实组件（AuthShell + Login）渲染的实时预览。
 *
 * 编辑器只维护草稿；完整外观和兼容字段由应用编辑页一次提交。
 */
const props = defineProps<{
  /** 空方法或空提供商是有效配置，不以演示数据代替。 */
  application: ApplicationDetail;
  groupName?: null | string;
}>();

const config = defineModel<LoginConfig>({ required: true });

/** 逐字段实时校验：非法项只提示，不影响编辑（校验提示在解析时已翻译，故在 computed 里重建） */
const issueText = computed(() =>
  normalizeLoginConfig(config.value).issues.join(t('loginConfig.editor.issueSeparator')),
);

const message = useMessage();

const importVisible = ref(false);
const importText = ref('');
const exportVisible = ref(false);
const exportText = ref('');
/** 导出类型 + 目标 clientId：标题由 computed 生成，切语言即时生效 */
const exportMode = ref<'legacy' | 'perApp'>('perApp');
const exportClientId = ref('');

const exportTitle = computed(() =>
  exportMode.value === 'legacy'
    ? t('loginConfig.editor.exportLegacyTitle')
    : t('loginConfig.editor.exportConfigTitle', { clientId: exportClientId.value }),
);

/** 预览：登录页 / 注册页（同一份配置同时作用于两者） */
const previewMode = ref<'login' | 'register'>('login');
/** 预览宽度：0 = 自适应编辑器面板；其余为模拟视口宽度 */
const previewWidth = ref(0);
/** 预览高度 */
const previewHeight = ref(640);

/** 常用视口宽度预设（配合 AuthShell 的容器断点，切窄会真的变成移动端布局） */
const widthOptions = computed(() => [
  { label: t('loginConfig.editor.widthAuto'), value: 0 },
  { label: t('loginConfig.editor.widthMobile'), value: 390 },
  { label: t('loginConfig.editor.widthTablet'), value: 820 },
  { label: t('loginConfig.editor.widthLaptop'), value: 1280 },
  { label: t('loginConfig.editor.widthWide'), value: 1600 },
]);

const previewSizeStyle = computed<Record<string, string>>(() => ({
  height: `${previewHeight.value}px`,
  width: previewWidth.value > 0 ? `${previewWidth.value}px` : '100%',
}));

function fieldValue(path: string): unknown {
  return getByPath(config.value, path);
}

function fieldUpdate(path: string, value: unknown) {
  setByPath(config.value as unknown as Record<string, unknown>, path, value);
}

/** 仅恢复外观草稿；页底「重置」仍可恢复到上次成功提交的完整快照。 */
function handleReset() {
  // Logo 地址同时属于应用基础信息，重置外观不应替换用户的品牌资源。
  const { logoDark, logoLight } = config.value.brand;
  config.value = normalizeLoginConfig({ brand: { logoDark, logoLight } }).config;
  message.success(t('loginConfig.editor.resetSuccess'));
}

function handleExport() {
  const clientId = applicationConfigKey(props.application);
  const document = {
    version: 2,
    applications: { [clientId || '<clientId>']: JSON.parse(JSON.stringify(config.value)) },
  };
  exportMode.value = 'perApp';
  exportClientId.value = clientId || '<clientId>';
  exportText.value = JSON.stringify(document, null, 2);
  exportVisible.value = true;
}

function handleExportLegacy() {
  exportMode.value = 'legacy';
  const fields = loginConfigToApplicationFields(config.value, props.application.loginFormSetting);
  exportText.value = JSON.stringify(fields, null, 2);
  exportVisible.value = true;
}

async function copyExport() {
  await navigator.clipboard.writeText(exportText.value);
  message.success(t('loginConfig.editor.copied'));
}

function handleImport() {
  try {
    let source: unknown = JSON.parse(importText.value);
    const clientId = applicationConfigKey(props.application);
    if (isPlainObject(source) && Object.hasOwn(source, 'applications')) {
      const entries = source.applications;
      if (!isPlainObject(entries) || !isSafeConfigKey(clientId) || !Object.hasOwn(entries, clientId)) {
        message.error(t('loginConfig.editor.importMissingApplication'));
        return;
      }
      source = entries[clientId];
    }

    // 只把校验后的字段合到草稿上，局部补丁不应清空未指定的 Logo 等已有字段。
    const patch = parseLoginConfigPatch(source);
    if (!patch || !Object.keys(patch).length) {
      message.error(t('loginConfig.editor.importInvalid'));
      return;
    }
    const { config: next } = normalizeLoginConfig(mergeDeep(config.value, patch));
    if (JSON.stringify(next).length > MAX_APPEARANCE_LENGTH) {
      message.error(t('applications.validation.appearanceTooLong', { limit: MAX_APPEARANCE_LENGTH }));
      return;
    }
    config.value = next;
    importVisible.value = false;
    message.success(t('loginConfig.editor.importSuccess'));
  } catch (error) {
    message.error(t('loginConfig.editor.importError', { message: (error as Error).message }));
  }
}
</script>

<template>
  <div class="lc">
    <section class="lc__editor">
      <div class="lc__toolbar">
        <NButton size="small" @click="handleReset">{{ t('loginConfig.editor.reset') }}</NButton>
        <NButton size="small" @click="importVisible = true">
          {{ t('loginConfig.editor.importJson') }}
        </NButton>
        <NButton size="small" @click="handleExport">{{ t('loginConfig.editor.exportJson') }}</NButton>
        <NButton size="small" @click="handleExportLegacy">
          {{ t('loginConfig.editor.exportLegacy') }}
        </NButton>
        <span class="app-hint">{{ t('loginConfig.editor.saveHint') }}</span>
      </div>

      <NAlert v-if="issueText" :bordered="false" type="warning">
        {{ issueText }}
      </NAlert>

      <NTabs class="lc__tabs" placement="left" type="line">
        <NTabPane
          v-for="group in CONFIG_GROUPS"
          :key="group.key"
          :name="group.key"
          :tab="t(group.labelKey)"
        >
          <div class="lc__fields">
            <div v-for="field in group.fields" :key="field.path" class="lc__field">
              <div class="lc__label">
                <span class="lc__label-text">{{ t(field.labelKey) }}</span>
                <span v-if="field.hintKey" class="app-hint">{{ t(field.hintKey) }}</span>
              </div>
              <ConfigFieldControl
                :field="field"
                :model-value="fieldValue(field.path)"
                @update:model-value="(value) => fieldUpdate(field.path, value)"
              />
            </div>
          </div>
        </NTabPane>
      </NTabs>
    </section>

    <section class="lc__preview">
      <div class="lc__preview-head">
        <NRadioGroup v-model:value="previewMode" size="small">
          <NRadioButton value="login">{{ t('loginConfig.editor.previewLogin') }}</NRadioButton>
          <NRadioButton value="register">{{ t('loginConfig.editor.previewRegister') }}</NRadioButton>
        </NRadioGroup>
        <span class="lc__preview-size">
          <span class="app-hint">{{ t('loginConfig.editor.previewWidth') }}</span>
          <NSelect
            v-model:value="previewWidth"
            :options="widthOptions"
            size="small"
            style="width: 116px"
          />
        </span>
        <span class="lc__preview-size">
          <span class="app-hint">{{ t('loginConfig.editor.previewHeight') }}</span>
          <NSlider
            v-model:value="previewHeight"
            :max="1400"
            :min="360"
            :step="20"
            style="width: 120px"
          />
          <span class="lc__preview-height-value">{{ previewHeight }}px</span>
        </span>
        <span class="app-hint">{{ t('loginConfig.editor.previewSizeHint') }}</span>
        <span v-if="config.customCss" class="app-hint">{{ t('loginConfig.editor.customCssNotPreviewed') }}</span>
      </div>
      <!-- 隔离整个预览（包括布局挂件和链接），仅外部预览控制条可操作。 -->
      <div
        class="lc__preview-body"
        inert
        :style="previewSizeStyle"
        @click.capture.stop.prevent
        @submit.capture.stop.prevent
        @keydown.capture.stop.prevent
        @keyup.capture.stop.prevent
      >
        <AuthShell
          :config="config"
          :preview-app-name="application.displayName || application.name"
          variant="embed"
        >
          <Login
            v-if="previewMode === 'login'"
            is-preview
            :config="config"
            :preview-application="application"
            :preview-group-name="groupName ?? undefined"
          />
          <Register
            v-else
            is-preview
            :config="config"
            :preview-application="application"
            :preview-group-name="groupName ?? undefined"
          />
        </AuthShell>
      </div>
    </section>

    <NModal
      v-model:show="importVisible"
      preset="card"
      style="width: 720px"
      :title="t('loginConfig.editor.importTitle')"
    >
      <textarea v-model="importText" class="lc__json" rows="16" spellcheck="false" />
      <template #footer>
        <NSpace justify="end">
          <NButton @click="importVisible = false">{{ t('loginConfig.editor.cancel') }}</NButton>
          <NButton type="primary" @click="handleImport">
            {{ t('loginConfig.editor.import') }}
          </NButton>
        </NSpace>
      </template>
    </NModal>

    <NModal v-model:show="exportVisible" preset="card" style="width: 720px" :title="exportTitle">
      <textarea class="lc__json" readonly rows="16" :value="exportText" />
      <template #footer>
        <NSpace justify="end">
          <NButton @click="exportVisible = false">{{ t('loginConfig.editor.close') }}</NButton>
          <NButton type="primary" @click="copyExport">{{ t('loginConfig.editor.copy') }}</NButton>
        </NSpace>
      </template>
    </NModal>
  </div>
</template>

<style lang="scss" scoped>
.lc {
  display: grid;
  gap: 16px;
  grid-template-columns: minmax(340px, 420px) minmax(0, 1fr);
  min-height: 560px;
}

.lc__editor {
  display: flex;
  overflow: auto;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
  padding: 12px;
  border: 1px solid var(--app-border);
  border-radius: 6px;
}

.lc__toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.lc__tabs {
  min-height: 0;
  flex: 1;
}

.lc__fields {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 4px 4px 8px 12px;
}

.lc__field {
  display: grid;
  align-items: center;
  gap: 8px;
  grid-template-columns: 130px minmax(0, 1fr);
}

.lc__label {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.lc__label-text {
  color: var(--app-text);
  font-size: 13px;
}

.lc__preview {
  display: flex;
  overflow-x: auto;
  overflow-y: hidden;
  flex-direction: column;
  min-width: 0;
  border: 1px solid var(--app-border);
  border-radius: 6px;
}

.lc__preview-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  padding: 10px 12px;
  border-bottom: 1px solid var(--app-border);
  font-weight: 500;
}

.lc__preview-body {
  overflow: hidden;
  flex: none;
  min-height: 0;
  margin-inline: auto;
  pointer-events: none;
  transition: width 0.15s ease;
}

.lc__preview-size {
  display: flex;
  align-items: center;
  gap: 6px;
}

.lc__preview-height-value {
  color: var(--app-text-muted);
  font-size: 12px;
  min-width: 46px;
}

.lc__json {
  width: 100%;
  padding: 10px;
  border: 1px solid var(--app-border);
  border-radius: 4px;
  background: var(--app-bg);
  color: var(--app-text);
  font-family: ui-monospace, monospace;
  font-size: 12px;
}
</style>
