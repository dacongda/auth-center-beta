import type { DataTableColumns, SelectOption } from 'naive-ui';

import type { Translate } from '@/locales';
import type { Provider } from '@/types/models';

import { h } from 'vue';

import { NButton, NPopconfirm, NSpace } from 'naive-ui';

/** Provider 类型 → 子类型候选 */
export const providerTypes: Record<string, string[]> = {
  Auth: ['OAuth2', 'OIDC', 'SAML', 'WeChat'],
  Captcha: [
    'Default',
    'Aliyun',
    'ReCaptchaV2',
    'HCaptcha',
    'Cloudflare',
    'TencentTsec',
  ],
  Email: ['SMTP'],
  SMS: ['Tencent', 'Twilio'],
  Storage: ['Local', 'S3'],
};

/** Provider 类型下拉选项：label 走词典，因此调用方必须放进 computed */
export function getProviderTypeOptions(t: Translate): SelectOption[] {
  return Object.keys(providerTypes).map((key) => ({
    label: t(`providers.type.${key}`),
    value: key,
  }));
}

// 模板只能绑定后端可保存的配置，不允许覆盖记录标识、密钥状态等管理字段。
export const configNames = [
  'clientId', 'clientSecret', 'configureUrl', 'authEndpoint', 'tokenEndpoint',
  'userInfoEndpoint', 'jwksEndpoint', 'scopes', 'tokenType', 'userInfoMap',
  'subject', 'body', 'linkBody', 'enableSSL', 'port', 'regionId', 'sceneId', 'domain', 'certId',
] as const satisfies readonly (keyof Provider)[];

export interface ProviderField {
  name: typeof configNames[number] | 'name' | 'displayName' | 'faviconUrl';
  labelKey?: string;
  label?: string;
  placeholder?: string;
  required?: boolean;
  options?: string[];
  default?: boolean | number | string;
  placeholderKey?: string;
  type?: 'text' | 'textarea' | 'select' | 'number' | 'switch' | 'password';
}

/**
 * 每种 Provider（类型 + 子类型）需要填写的字段。
 * 顺序即表单渲染顺序，与旧版保持一致。
 */
export const providerFieldArray: Record<string, Record<string, ProviderField[]>> = {
  Auth: {
    OAuth2: [
      { labelKey: 'providers.form.field.clientId', name: 'clientId' },
      { labelKey: 'providers.form.field.clientSecret', name: 'clientSecret' },
      { labelKey: 'providers.form.field.authEndpoint', name: 'authEndpoint' },
      { labelKey: 'providers.form.field.tokenEndpoint', name: 'tokenEndpoint' },
      {
        default: 'Bearer',
        labelKey: 'providers.form.field.tokenType',
        name: 'tokenType',
      },
      {
        labelKey: 'providers.form.field.userInfoEndpoint',
        name: 'userInfoEndpoint',
      },
      { labelKey: 'providers.form.field.scopes', name: 'scopes' },
      { labelKey: 'providers.form.field.userInfoMap', name: 'userInfoMap' },
    ],
    OIDC: [
      { labelKey: 'providers.form.field.clientId', name: 'clientId' },
      { labelKey: 'providers.form.field.clientSecret', name: 'clientSecret' },
      { labelKey: 'providers.form.field.oidcDiscovery', name: 'configureUrl' },
      {
        default: false,
        labelKey: 'providers.form.field.useUserInfoEndpoint',
        name: 'enableSSL',
      },
      { labelKey: 'providers.form.field.scopes', name: 'scopes' },
      { labelKey: 'providers.form.field.jwksEndpoint', name: 'jwksEndpoint' },
      {
        labelKey: 'providers.form.field.jwks',
        name: 'body',
        placeholderKey: 'providers.form.field.jwksBodyPlaceholder',
        type: 'textarea',
      },
      { default: 'code', labelKey: 'providers.form.field.responseType', name: 'tokenType' },
      {
        labelKey: 'providers.form.field.authEndpoint',
        name: 'authEndpoint',
        type: 'textarea',
      },
      { labelKey: 'providers.form.field.tokenEndpoint', name: 'tokenEndpoint' },
      {
        labelKey: 'providers.form.field.userInfoEndpoint',
        name: 'userInfoEndpoint',
      },
      { labelKey: 'providers.form.field.userInfoMap', name: 'userInfoMap' },
    ],
    SAML: [
      { labelKey: 'providers.form.field.idpMetadataUrl', name: 'configureUrl' },
      { labelKey: 'providers.form.field.idpMetadata', name: 'body', type: 'textarea' },
      { default: false, labelKey: 'providers.form.field.requestSigning', name: 'enableSSL' },
      { labelKey: 'providers.form.field.userInfoMap', name: 'userInfoMap' },
    ],
    WeChat: [
      { labelKey: 'providers.form.field.appId', name: 'clientId' },
      { labelKey: 'providers.form.field.appSecret', name: 'clientSecret' },
      {
        labelKey: 'providers.form.field.authEndpointOptional',
        name: 'authEndpoint',
      },
      {
        labelKey: 'providers.form.field.tokenEndpointOptional',
        name: 'tokenEndpoint',
      },
      {
        labelKey: 'providers.form.field.userInfoEndpointOptional',
        name: 'userInfoEndpoint',
      },
      { labelKey: 'providers.form.field.scopesDefault', name: 'scopes' },
      {
        labelKey: 'providers.form.field.userInfoMapOptional',
        name: 'userInfoMap',
      },
    ],
  },
  Captcha: {
    Aliyun: [
      { labelKey: 'providers.form.field.accessKeyId', name: 'clientId' },
      {
        labelKey: 'providers.form.field.accessKeySecret',
        name: 'clientSecret',
      },
      { labelKey: 'providers.form.field.identityTag', name: 'authEndpoint' },
      { labelKey: 'providers.form.field.sceneId', name: 'sceneId' },
    ],
    Cloudflare: [
      { labelKey: 'providers.form.field.accessKeyId', name: 'clientId' },
      {
        labelKey: 'providers.form.field.accessKeySecret',
        name: 'clientSecret',
      },
    ],
    Default: [
      { default: 4, labelKey: 'providers.form.field.captchaLength', name: 'port' },
    ],
    HCaptcha: [
      { labelKey: 'providers.form.field.accessKeyId', name: 'clientId' },
      {
        labelKey: 'providers.form.field.accessKeySecret',
        name: 'clientSecret',
      },
    ],
    ReCaptchaV2: [
      { labelKey: 'providers.form.field.accessKeyId', name: 'clientId' },
      {
        labelKey: 'providers.form.field.accessKeySecret',
        name: 'clientSecret',
      },
    ],
    TencentTsec: [
      { labelKey: 'providers.form.field.accessKeyId', name: 'clientId' },
      {
        labelKey: 'providers.form.field.accessKeySecret',
        name: 'clientSecret',
      },
      { labelKey: 'providers.form.field.appId', name: 'authEndpoint' },
      { labelKey: 'providers.form.field.appSecret', name: 'configureUrl' },
      { labelKey: 'providers.form.field.regionId', name: 'regionId' },
    ],
  },
  Email: {
    SMTP: [
      { labelKey: 'providers.form.field.username', name: 'clientId' },
      { labelKey: 'providers.form.field.password', name: 'clientSecret' },
      { labelKey: 'providers.form.field.smtpServer', name: 'configureUrl' },
      { default: 465, labelKey: 'providers.form.field.port', name: 'port' },
      { default: false, labelKey: 'providers.form.field.enableEncryption', name: 'enableSSL' },
      { labelKey: 'providers.form.field.subject', name: 'subject' },
      { labelKey: 'providers.form.field.emailBody', name: 'body' },
      { labelKey: 'providers.form.field.linkBody', name: 'linkBody' },
    ],
  },
  SMS: {
    Tencent: [
      { labelKey: 'providers.form.field.secretId', name: 'clientId' },
      { labelKey: 'providers.form.field.secretKey', name: 'clientSecret' },
      { labelKey: 'providers.form.field.appId', name: 'configureUrl' },
      { labelKey: 'providers.form.field.signName', name: 'authEndpoint' },
      { labelKey: 'providers.form.field.templateId', name: 'tokenEndpoint' },
      { labelKey: 'providers.form.field.regionId', name: 'regionId' },
      { labelKey: 'providers.form.field.senderId', name: 'sceneId' },
    ],
    Twilio: [
      { labelKey: 'providers.form.field.accountSid', name: 'clientId' },
      { labelKey: 'providers.form.field.authToken', name: 'clientSecret' },
      { labelKey: 'providers.form.field.senderNumber', name: 'authEndpoint' },
      { labelKey: 'providers.form.field.templateId', name: 'tokenEndpoint' },
      { labelKey: 'providers.form.field.regionId', name: 'regionId' },
      { labelKey: 'providers.form.field.edge', name: 'sceneId' },
    ],
  },
  Storage: {
    Local: [{ default: '', labelKey: 'providers.form.field.pathPrefix', name: 'body' }],
    S3: [
      { labelKey: 'providers.form.field.endpoint', name: 'configureUrl' },
      { labelKey: 'providers.form.field.accessKey', name: 'clientId' },
      { labelKey: 'providers.form.field.secretAccessKey', name: 'clientSecret' },
      { default: false, labelKey: 'providers.form.field.enableHttps', name: 'enableSSL' },
      { labelKey: 'providers.form.field.bucket', name: 'subject' },
      { default: '', labelKey: 'providers.form.field.prefix', name: 'body' },
      { labelKey: 'providers.form.field.pathStyle', name: 'authEndpoint' },
      { labelKey: 'providers.form.field.region', name: 'regionId' },
    ],
  },
};

/*
 * 默认邮件模板属于提交给后端的默认值，按规范不翻译（i18n-ignore 让校验脚本跳过）。
 * 验证码邮件模板（%code% 替换为验证码）
 */
const defaultEmailBody = /* i18n-ignore 默认值不翻译 */ `<!DOCTYPE html>
<html>
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>您的验证码</title>
  </head>
  <body>
    <style>
      body { background: #f6f8fa; font-family: "Segoe UI", "Arial", "PingFang SC", "Microsoft YaHei", sans-serif; margin: 0; padding: 0; }
      .container { max-width: 400px; margin: 40px auto; background: #fff; border-radius: 10px; box-shadow: 0 2px 8px rgba(0,0,0,0.06); padding: 32px 24px; }
      .title { font-size: 22px; color: #222; font-weight: 600; margin-bottom: 16px; text-align: center; }
      .desc { color: #666; font-size: 15px; margin-bottom: 24px; text-align: center; }
      .code-box { background: #f0f4f8; border-radius: 6px; padding: 18px 0; text-align: center; font-size: 32px; letter-spacing: 12px; color: #0078d4; font-weight: bold; margin-bottom: 24px; }
      .tip { color: #999; font-size: 13px; text-align: center; }
    </style>
    <div class="container">
      <div class="title">您的验证码</div>
      <div class="desc">请在提示时间内输入以下验证码</div>
      <div class="code-box">%code%</div>
      <div class="tip">验证码有效期为2分钟，请勿泄露给他人。</div>
    </div>
  </body>
</html>`;

/** 重置密码链接邮件模板（%link% 替换为重置链接） */
const defaultLinkBody = /* i18n-ignore 默认值不翻译 */ `<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>重置密码</title>
  <style>
    body { background: #f6f8fa; font-family: 'Segoe UI', 'Arial', 'PingFang SC', 'Microsoft YaHei', sans-serif; margin: 0; padding: 0; }
    .container { max-width: 400px; margin: 40px auto; background: #fff; border-radius: 10px; box-shadow: 0 2px 8px rgba(0,0,0,0.06); padding: 32px 24px; }
    .title { font-size: 22px; color: #222; font-weight: 600; margin-bottom: 16px; text-align: center; }
    .desc { color: #666; font-size: 15px; margin-bottom: 24px; text-align: center; }
    .code-box { background: #f0f4f8; border-radius: 6px; padding: 18px 0; text-align: center; font-size: 32px; color: #0078d4; font-weight: bold; margin-bottom: 24px; }
    .tip { color: #999; font-size: 13px; text-align: center; }
    .link { color: #0078d4; }
  </style>
</head>
<body>
  <div class="container">
    <div class="title">重置密码链接</div>
    <div class="desc">请在提示时间内进入链接并重置密码</div>
    <div class="code-box"><a href="%link%" class="link">重置密码</a></div>
    <div class="tip">链接有效期为2分钟，请尽快重置。</div>
    <div class="tip" style="text-align: left; margin-top:20px;">或复制此链接 %link%</div>
  </div>
</body>
</html>`;

export const DefaultEmailTemplate = {
  body: defaultEmailBody,
  linkBody: defaultLinkBody,
};

/** 再次打开时，模板补充的已保存配置也应可见、可编辑。 */
export function providerFields(source: Provider): ProviderField[] {
  const preset = providerFieldArray[source.type]?.[source.subType] ?? [];
  const extra = configNames.filter(name => source[name] != null && source[name] !== '' &&
    !preset.some(field => field.name === name));
  return [...preset, ...extra.map(name => ({ name }))];
}

/** 详情、重置、提交共用：只取当前子类型的配置，避免带上其他服务的同名字段。 */
export function providerFormValues(source: Provider): Provider {
  const { type, subType, id, name, displayName, faviconUrl, createdAt, updatedAt } = source;
  const fields = providerFields(source);

  const values: Provider = {
    type, subType, id, name, displayName, faviconUrl, createdAt, updatedAt,
    ...Object.fromEntries(fields.map((field) => [
      field.name, source[field.name] ?? field.default,
    ])),
  };
  if (type === 'Email') {
    values.body ??= DefaultEmailTemplate.body;
    values.linkBody ??= DefaultEmailTemplate.linkBody;
  } else if (values.body === DefaultEmailTemplate.body) {
    // 兼容曾把默认邮件模板写入 JWKS、SAML 元数据或存储前缀的记录。
    values.body = '';
  }
  if (type === 'Auth' || source.userInfoMap) {
    values.userInfoMap = { ...source.userInfoMap };
    if (subType === 'OIDC' && values.tokenType !== 'id_token') values.tokenType = 'code';
  }
  if (type === 'Captcha' && subType === 'Default' && values.port === 463) {
    values.port = 4;
  }
  return values;
}

export interface ProviderColumnHandlers {
  t: Translate;
  onDelete: (row: Provider) => void;
  onEdit: (row: Provider) => void;
}

/** 提供商列表列定义 */
export function getProviderColumns(
  handlers: ProviderColumnHandlers,
): DataTableColumns<Provider> {
  const { t } = handlers;
  return [
    { key: 'id', title: t('providers.columns.id'), width: 80 },
    { key: 'name', minWidth: 160, title: t('providers.columns.name') },
    {
      key: 'displayName',
      minWidth: 140,
      title: t('providers.columns.displayName'),
    },
    { key: 'type', width: 120, title: t('providers.columns.type') },
    { key: 'subType', width: 140, title: t('providers.columns.subType') },
    {
      fixed: 'right',
      key: 'action',
      render: (row) =>
        h(NSpace, { justify: 'center' }, () => [
          h(
            NButton,
            { onClick: () => handlers.onEdit(row), text: true, type: 'primary' },
            () => t('common.edit'),
          ),
          h(
            NPopconfirm,
            { onPositiveClick: () => handlers.onDelete(row) },
            {
              default: () => t('providers.list.deleteConfirm', { name: row.name ?? '' }),
              trigger: () =>
                h(NButton, { text: true, type: 'error' }, () =>
                  t('common.delete'),
                ),
            },
          ),
        ]),
      title: t('providers.columns.action'),
      align: 'center',
      titleAlign: 'center',
      width: 140,
    },
  ];
}
