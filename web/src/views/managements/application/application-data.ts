import type { DataTableColumns, SelectOption } from 'naive-ui';
import type { VNode } from 'vue';

import type { Translate } from '@/locales';
import type { ApplicationDetail } from '@/types/models';

import { h } from 'vue';

import { NButton, NPopconfirm, NSpace, NTag } from 'naive-ui';

/**
 * 应用编辑页的静态配置：
 * - Provider 与登录方式的规则矩阵（决定"提供商列表"里可选的规则）
 * - 登录方式下拉
 * - 证书下拉的渲染
 */

/** 单条 Provider 规则：是否多选 + 可选规则 */
export interface ProviderRule {
  multiple: boolean;
  options: { label: string; value: string }[];
}

/** 登录方式条目：名称 + 可选规则 */
export interface LoginMethodOption {
  label: string;
  rule?: { label: string; value: string }[];
}

/**
 * Provider 类型 → 子类型 → 可选规则。
 * 规则文案含译文，调用方需放进 computed 才能跟随语言切换。
 */
export function getProviderRule(
  t: Translate,
): Record<string, Record<string, ProviderRule>> {
  const login = { label: t('applications.providerRule.login'), value: 'Login' };
  const register = { label: t('applications.providerRule.register'), value: 'Register' };
  const defaultOption = { label: t('applications.providerRule.default'), value: 'Default' };
  return {
    Auth: {
      OAuth2: { multiple: true, options: [login, register] },
      OIDC: { multiple: true, options: [login, register] },
      SAML: {
        multiple: true,
        options: [
          login,
          register,
          {
            label: t('applications.providerRule.compressRequest'),
            value: 'Compressed',
          },
        ],
      },
      WeChat: { multiple: true, options: [login, register] },
    },
    Captcha: {
      Default: {
        multiple: false,
        options: [
          { label: t('applications.providerRule.captchaMath'), value: 'Calculate' },
          { label: t('applications.providerRule.captchaNumber'), value: 'Number' },
          { label: t('applications.providerRule.captchaAlphabet'), value: 'Alphabet' },
          { label: t('applications.providerRule.captchaLetter'), value: 'Letter' },
        ],
      },
    },
    Email: {
      SMTP: {
        multiple: true,
        options: [
          defaultOption,
          register,
          {
            label: t('applications.providerRule.forgetPassword'),
            value: 'ForgetPassword',
          },
        ],
      },
    },
    SMS: {
      Tencent: { multiple: true, options: [defaultOption, register] },
      Twilio: { multiple: true, options: [defaultOption, register] },
    },
    Storage: {
      Local: { multiple: true, options: [] },
      S3: { multiple: true, options: [] },
    },
  };
}

/**
 * 登录方式（name 与后端约定一致：小写）。
 * 名称与规则文案含译文，调用方需放进 computed 才能跟随语言切换。
 */
export function getLoginMethod(t: Translate): Record<string, LoginMethodOption> {
  return {
    code: {
      label: t('applications.loginMethod.code'),
      rule: [
        { label: t('common.all'), value: '' },
        { label: t('applications.loginMethod.rules.smsOnly'), value: 'onlySms' },
        { label: t('applications.loginMethod.rules.emailOnly'), value: 'onlyEmail' },
      ],
    },
    passkey: { label: t('applications.loginMethod.passkey') },
    password: { label: t('applications.loginMethod.password') },
  };
}

/** SAML 属性 nameFormat 候选值（OASIS 标识符，不翻译） */
export const samlNameFormats: SelectOption[] = [
  {
    label: 'unspecified',
    value: 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified',
  },
  {
    label: 'persistent',
    value: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
  },
  {
    label: 'transient',
    value: 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient',
  },
  { label: 'basic', value: 'urn:oasis:names:tc:SAML:2.0:attrname-format:basic' },
  { label: 'uri', value: 'urn:oasis:names:tc:SAML:2.0:attrname-format:uri' },
];

/** scope 候选值（OAuth2 协议字段，不翻译） */
export const scopeOptions: SelectOption[] = [
  { label: 'email', value: 'email' },
  { label: 'phone', value: 'phone' },
  { label: 'profile', value: 'profile' },
];

/** 证书下拉项：名称 + 算法标签 */
export function renderCertLabel(option: SelectOption): VNode {
  const raw = option as SelectOption & { cryptoAlgorithm?: string };
  return h('span', { class: 'cert-option' }, [
    `${String(raw.name ?? raw.label ?? '')} `,
    h(NTag, { bordered: false, size: 'small', type: 'success' }, () =>
      String(raw.cryptoAlgorithm ?? ''),
    ),
  ]);
}

export interface ApplicationColumnHandlers {
  onDelete: (row: ApplicationDetail) => void;
  onEdit: (row: ApplicationDetail) => void;
  t: Translate;
}

/** 应用列表列定义（含译文，调用方需包进 computed 才能跟随语言切换） */
export function getApplicationColumns(
  handlers: ApplicationColumnHandlers,
): DataTableColumns<ApplicationDetail> {
  const { t } = handlers;
  return [
    { key: 'id', title: t('applications.columns.id'), width: 80 },
    { key: 'name', minWidth: 140, title: t('applications.columns.name') },
    {
      key: 'displayName',
      minWidth: 140,
      title: t('applications.columns.displayName'),
    },
    {
      ellipsis: { tooltip: true },
      key: 'clientId',
      minWidth: 220,
      title: t('applications.columns.clientId'),
    },
    {
      fixed: 'right',
      key: 'action',
      render: (row) =>
        h(NSpace, { justify: 'center' }, () => [
          h(
            NButton,
            {
              onClick: () => handlers.onEdit(row),
              text: true,
              type: 'primary',
            },
            () => t('applications.actions.edit'),
          ),
          h(
            NPopconfirm,
            { onPositiveClick: () => handlers.onDelete(row) },
            {
              default: () =>
                t('applications.confirm.deleteApplication', { name: row.name ?? '' }),
              trigger: () =>
                h(NButton, { text: true, type: 'error' }, () =>
                  t('applications.actions.delete'),
                ),
            },
          ),
        ]),
      title: t('common.actions'),
      align: 'center',
      titleAlign: 'center',
      width: 140,
    },
  ];
}
