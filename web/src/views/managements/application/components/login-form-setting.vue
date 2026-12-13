<script lang="ts" setup>
import type { LoginFormSetting } from '@/types/models';

import { NInput, NSelect, NSwitch } from 'naive-ui';

import { t } from '@/locales';

/**
 * 登录表单外观配置表：每个表单项的 style 字符串、规则、可见性。
 * style 会原样内联到登录页对应元素上（后端下发的自由格式 CSS）。
 */
const setting = defineModel<LoginFormSetting>('value', { required: true });

const panelRuleOptions = ['center', 'left', 'right'].map((item) => ({
  label: item,
  value: item,
}));

const logoRuleOptions = ['side-only', 'top-only', 'all'].map((item) => ({
  label: item,
  value: item,
}));

/** 懒创建子对象，避免后端返回缺字段时写入失败 */
function setField(
  key: Exclude<keyof LoginFormSetting, 'appearanceJson'>,
  field: 'rule' | 'style' | 'visible',
  value: unknown,
) {
  if (!setting.value[key]) {
    setting.value[key] = { rule: '', style: '', visible: true };
  }
  const item = setting.value[key]!;
  if (field === 'visible') item.visible = value as boolean;
  else if (field === 'rule') item.rule = value as string;
  else item.style = value as string;
}
</script>

<template>
  <table class="login-form-setting">
    <thead>
      <tr>
        <th>{{ t('applications.loginForm.columnItem') }}</th>
        <th>{{ t('applications.loginForm.columnStyle') }}</th>
        <th style="width: 200px">{{ t('applications.loginForm.columnRule') }}</th>
        <th style="width: 70px">{{ t('applications.loginForm.columnVisible') }}</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td>{{ t('applications.loginForm.loginPanel') }}</td>
        <td>
          <NInput
            size="small"
            :value="setting.loginPanel?.style"
            @update:value="(value) => setField('loginPanel', 'style', value)"
          />
        </td>
        <td>
          <NSelect
            size="small"
            :options="panelRuleOptions"
            :value="setting.loginPanel?.rule"
            @update:value="(value) => setField('loginPanel', 'rule', value)"
          />
        </td>
        <td></td>
      </tr>
      <tr>
        <td>{{ t('applications.loginForm.loginBackground') }}</td>
        <td>
          <NInput
            size="small"
            :value="setting.loginBackground?.style"
            @update:value="(value) => setField('loginBackground', 'style', value)"
          />
        </td>
        <td></td>
        <td>
          <NSwitch
            size="small"
            :value="!!setting.loginBackground?.visible"
            @update:value="(value) => setField('loginBackground', 'visible', value)"
          />
        </td>
      </tr>
      <tr>
        <td>{{ t('applications.loginForm.formLogo') }}</td>
        <td>
          <NInput
            size="small"
            :value="setting.formLogo?.style"
            @update:value="(value) => setField('formLogo', 'style', value)"
          />
        </td>
        <td>
          <NSelect
            size="small"
            :options="logoRuleOptions"
            :value="setting.formLogo?.rule"
            @update:value="(value) => setField('formLogo', 'rule', value)"
          />
        </td>
        <td>
          <NSwitch
            size="small"
            :value="!!setting.formLogo?.visible"
            @update:value="(value) => setField('formLogo', 'visible', value)"
          />
        </td>
      </tr>
      <tr>
        <td>{{ t('applications.loginForm.input') }}</td>
        <td>
          <NInput
            size="small"
            :value="setting.input?.style"
            @update:value="(value) => setField('input', 'style', value)"
          />
        </td>
        <td></td>
        <td></td>
      </tr>
      <tr>
        <td>{{ t('applications.loginForm.loginButton') }}</td>
        <td>
          <NInput
            size="small"
            :value="setting.loginButton?.style"
            @update:value="(value) => setField('loginButton', 'style', value)"
          />
        </td>
        <td></td>
        <td></td>
      </tr>
      <tr>
        <td>{{ t('applications.loginForm.thirdPartyLogin') }}</td>
        <td>
          <NInput
            size="small"
            :value="setting.thirdPartLogin?.style"
            @update:value="(value) => setField('thirdPartLogin', 'style', value)"
          />
        </td>
        <td></td>
        <td></td>
      </tr>
    </tbody>
  </table>
</template>

<style lang="scss" scoped>
.login-form-setting {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;

  th,
  td {
    padding: 6px 8px;
    border-bottom: 1px solid var(--app-border);
    text-align: left;
    vertical-align: middle;
  }

  th {
    color: var(--app-text-muted);
    font-weight: 500;
  }
}
</style>
