<script lang="ts" setup>
import type { ApplicationVirtualGroupOption } from '@/api';
import type {
  ApplicationDetail,
  Group,
  GroupRoleRule,
  LoginFormSetting as LoginFormSettingModel,
} from '@/types/models';

import { computed, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import {
  NAlert,
  NButton,
  NCard,
  NCheckbox,
  NCheckboxGroup,
  NDynamicInput,
  NFlex,
  NForm,
  NFormItem,
  NGrid,
  NGridItem,
  NInput,
  NInputGroup,
  NInputNumber,
  NPopconfirm,
  NResult,
  NSelect,
  NSpin,
  NSwitch,
  NTabPane,
  NTabs,
  NText,
  NTreeSelect,
  useMessage,
} from 'naive-ui';

import {
  addApplicationApi,
  getApplicationApi,
  getApplicationOptionsApi,
  getGroupTreeApi,
  updateApplicationApi,
} from '@/api';
import AppIcon from '@/components/AppIcon.vue';
import AppPage from '@/components/AppPage.vue';
import LoginConfigEditor from '@/components/login-config/LoginConfigEditor.vue';
import type { LoginConfig } from '@/login-config';
import {
  MAX_APPEARANCE_LENGTH,
  applicationConfigKey,
  clearAppLocalOverride,
  loginConfigToApplicationFields,
  normalizeLoginConfig,
  resolveLoginConfig,
} from '@/login-config';
import { t } from '@/locales';
import { useFeaturesStore } from '@/stores/features';
import { usePreferencesStore } from '@/stores/preferences';
import { useUserStore } from '@/stores/user';
import { RoleEnum } from '@/types/user';
import { parseColor, toHslString } from '@/utils/color';
import { businessRoles, getFlatGroupTree, getInheritedRoles, isBusinessRole } from '@/utils/group';

import {
  getLoginMethod,
  getProviderRule,
  renderCertLabel,
  samlNameFormats,
  scopeOptions,
} from './application-data';

/**
 * 应用新增 / 编辑
 * 页签：基础信息、认证信息、认证链接、提供商与表单、主题与个性化(登录页外观)
 *
 * 同一份外观草稿供基础信息、编辑器和预览使用，随应用提交完整外观及兼容字段。
 */
defineOptions({ name: 'EditApplication' });

const route = useRoute();
const router = useRouter();
const message = useMessage();
const preferences = usePreferencesStore();
const userStore = useUserStore();
const features = useFeaturesStore();
const canEditPayment = computed(() => userStore.isPlatformAdmin && features.paymentReady);

const appId = computed(() => (route.params.id ? Number(route.params.id) : null));

const certOptions = ref<Record<string, any>[]>([]);
const providerOptions = ref<Record<string, any>[]>([]);
const detailProviders = ref<Record<string, any>[]>([]);
const groupTree = ref<Group[]>([]);
const groupRoleOptions = ref<Record<number, string[]>>({});
const virtualGroups = ref<ApplicationVirtualGroupOption[]>([]);

/** 认证链接页签里选择的登入群组 */
const linkGroupName = ref<null | string>(null);

const defaultPrimaryColor = computed(() => {
  const parsed = parseColor(preferences.state.theme.colorPrimary);
  return parsed ? toHslString(parsed) : 'hsl(212, 100%, 45%)';
});

/** 登录表单配置的默认值（后端可能返回 null） */
function createDefaultLoginFormSetting(): LoginFormSettingModel {
  return {
    formLogo: { rule: 'all', style: '', visible: true },
    input: { rule: '', style: '', visible: true },
    loginBackground: { rule: '', style: '', visible: true },
    loginButton: { rule: '', style: '', visible: true },
    loginPanel: { rule: 'right', style: '', visible: true },
    thirdPartLogin: { rule: '', style: '', visible: true },
  };
}

function createEmptyApplication(): ApplicationDetail {
  return {
    accessExpiredSecond: 300,
    certId: null,
    clientId: '',
    clientSecret: '',
    displayName: '',
    enableAuthorizeConfirm: false,
    expiredSecond: 168 * 3600,
    failLoginForzenMinute: 15,
    failLoginLimit: 5,
    faviconUrl: '/AuthCenterWideLogo.svg',
    groupIds: [],
    groupRoleRules: [],
    id: 0,
    loginFormSetting: createDefaultLoginFormSetting(),
    loginMethods: [
      { name: 'password', rule: '' },
      { name: 'code', rule: '' },
      { name: 'passkey', rule: '' },
    ],
    logoDarkUrl: '/AuthCenterWideDarkLogo.svg',
    logoUrl: '/AuthCenterLogo.svg',
    name: '',
    providerItems: [],
    redirectUrls: [],
    samlAudiences: [],
    samlAttributes: [],
    samlEncrypt: false,
    samlRedirects: [],
    samlResponseCompress: false,
    scopes: [],
    theme: {
      primaryColor: defaultPrimaryColor.value,
      radius: String(preferences.state.theme.radius),
    },
    virtualGroupIds: [],
  };
}

const form = ref<ApplicationDetail>(createEmptyApplication());
const loginConfig = ref<LoginConfig>(normalizeLoginConfig().config);
const ready = ref(false);
const loadFailed = ref(false);
const retryCount = ref(0);
const saving = ref(false);
let snapshot = '';
let savedKey = '';

/** 仅加载或成功保存时更新基线；重置不再重新读取可能已变化的浏览器覆盖。 */
function acceptApplication(data: ApplicationDetail, config: LoginConfig) {
  form.value = data;
  loginConfig.value = config;
  snapshot = JSON.stringify({ data, config });
  savedKey = applicationConfigKey(data);
}

watch([appId, retryCount], async ([id], _previous, onCleanup) => {
  if (route.name !== 'AddApplication' && route.name !== 'EditApplication') return;
  ready.value = false;
  loadFailed.value = false;
  linkGroupName.value = null;
  let stale = false;
  onCleanup(() => { stale = true; });
  if (id !== null && (!Number.isInteger(id) || id <= 0)) {
    loadFailed.value = true;
    return;
  }

  try {
    const [groups, { providers, certs, groupMemberRoles, virtualGroups: candidates }, detail] = await Promise.all([
      getGroupTreeApi(userStore.managementGroupId),
      getApplicationOptionsApi(),
      id ? getApplicationApi({ id }) : null,
    ]);
    if (stale) return;
    groupTree.value = groups;
    providerOptions.value = providers ?? [];
    detailProviders.value = (detail?.providers ?? []) as Record<string, any>[];
    certOptions.value = certs ?? [];
    virtualGroups.value = (candidates ?? []).filter(
      (group) => userStore.isPlatformAdmin || group.rootGroupId === userStore.managementGroupId,
    );

    const data = createEmptyApplication();
    if (id) {
      if (!detail) {
        loadFailed.value = true;
        return;
      }
      Object.assign(data, detail, { id, loginMethods: detail.loginMethods ?? [] });
    } else {
      // 有虚拟群组时让管理员明确选择，避免仅想授权虚拟组却默认放行整个组织。
      if (userStore.managementGroupId && groups.length && !virtualGroups.value.length) {
        data.groupIds = [userStore.managementGroupId];
      }
      data.clientId = crypto.randomUUID().replaceAll('-', '');
      data.clientSecret = crypto.randomUUID().replaceAll('-', '');
      if (certs?.[0]?.id) data.certId = Number(certs[0].id);
    }
    // Keep saved roles selectable even if their last holder has since left the group.
    const options = { ...groupMemberRoles };
    for (const { groupId, roles } of data.groupRoleRules ?? []) {
      options[groupId] = [...(options[groupId] ?? []), ...roles];
    }
    groupRoleOptions.value = options;
    acceptApplication(data, resolveLoginConfig({ application: data }).config);
    ready.value = true;
  } catch {
    // 不允许用默认表单覆盖未加载的应用；重试会重新请求详情和所有下拉选项。
    if (!stale) loadFailed.value = true;
  }
}, { immediate: true });

/** 先检查原始地址，避免 URL 解析器把 /path/../* 等路径规范化成整站通配符。 */
function validRedirect(value?: string, allowWildcard = false): boolean {
  if (!value || /[\s\p{Cc}#\\]/u.test(value)) return false;
  const parts = /^https?:\/\/([^/?@*%,]+)([/?].*)?$/i.exec(value);
  if (!parts || parts[1].endsWith(':')) return false;
  if (value.includes('*') && (!allowWildcard || parts[2] !== '/*')) return false;
  try {
    const { hostname, port } = new URL(value);
    if (port === '0') return false;
    // URL 已校验方括号内的 IPv6，并把国际化域名转为 ASCII。
    return hostname.startsWith('[') || hostname.replace(/\.$/, '').split('.')
      .every((label) => /^[a-z0-9_][a-z0-9_-]{0,62}$/i.test(label));
  } catch {
    return false;
  }
}

/**
 * 提交前清洗：后端大量字段是不可空 int/string，前端表单允许「空行 / 清空输入 / null」，
 * 原样提交会触发 JSON 反序列化失败或落库脏值，这里统一归一化。
 */
function sanitizeForSubmit(form: ApplicationDetail): null | string {
  if (!form.name?.trim()) return t('applications.validation.nameRequired');
  form.groupIds ??= [];
  form.virtualGroupIds ??= [];
  if (!userStore.isPlatformAdmin) {
    const allowedIds = new Set(getFlatGroupTree(groupTree.value).map((group) => group.id));
    const allowedVirtualIds = new Set(virtualGroups.value.map((group) => group.id));
    if (
      (!form.groupIds.length && !form.virtualGroupIds.length)
      || !form.groupIds.every((id) => id > 0 && allowedIds.has(id))
      || !form.virtualGroupIds.every((id) => id > 0 && allowedVirtualIds.has(id))
    ) {
      return t('applications.validation.groupsRequired');
    }
  }
  // 筛选开启时，空列表明确表示禁止登录，不能丢弃该群组的规则。
  const selected = new Set(form.groupIds);
  form.groupRoleRules = (form.groupRoleRules ?? []).filter(({ groupId }) => selected.has(groupId));
  for (const rule of form.groupRoleRules) {
    const roles = [...new Set(rule.roles.map((role) => role.trim()))];
    if (roles.some((role) => role !== RoleEnum.ADMIN && role !== RoleEnum.USER && !isBusinessRole(role))) {
      const group = groupRoleRows.value.find(({ id }) => id === rule.groupId)?.name ?? rule.groupId;
      return t('applications.validation.groupRoleInvalid', { group });
    }
    rule.roles = roles;
  }

  // 1) 签名证书必填（后端 CertId 是非空 int）
  if (form.certId == null || Number(form.certId) <= 0) {
    return t('applications.validation.certificateRequired');
  }
  form.certId = Number(form.certId);

  // 只跳过纯空行，不修改精确匹配所需的原始 URL；错误行号与表单保持一致。
  const redirects = [];
  for (const [index, url] of (form.redirectUrls ?? []).entries()) {
    if (!url?.trim()) continue;
    if (!validRedirect(url, true)) return t('applications.validation.redirectInvalid', { row: index + 1 });
    redirects.push(url);
  }
  form.redirectUrls = redirects;

  const samlRedirects = [];
  for (const [index, mapping] of (form.samlRedirects ?? []).entries()) {
    if (!mapping?.issuer?.trim() && !mapping?.redirectUrl?.trim()) continue;
    if (!validRedirect(mapping.redirectUrl)) {
      return t('applications.validation.samlRedirectInvalid', { row: index + 1 });
    }
    samlRedirects.push(mapping);
  }
  form.samlRedirects = samlRedirects;

  // 2) 数值字段清空后会变成 null，回落到默认值
  const numberDefaults: Record<string, number> = {
    accessExpiredSecond: 300,
    expiredSecond: 168 * 3600,
    failLoginForzenMinute: 15,
    failLoginLimit: 5,
  };
  for (const [key, fallback] of Object.entries(numberDefaults)) {
    const current = (form as Record<string, unknown>)[key];
    if (current === null || current === undefined || Number.isNaN(Number(current))) {
      (form as Record<string, unknown>)[key] = fallback;
    }
  }

  // 3) 登陆方式：丢弃未选择方式的行（后端 Name 不可空，空值会让登录校验 NRE）
  form.loginMethods = (form.loginMethods ?? [])
    .filter((item) => Boolean(item.name))
    .map((item) => ({ ...item, rule: item.rule ?? '' }));

  // 4) 只有内置图形验证码使用 Rule[0]；云验证码不需要、也没有规则可选。
  form.providerItems = (form.providerItems ?? []).filter(
    (item) => item.providerId !== null && item.providerId !== undefined,
  );
  for (const item of form.providerItems) {
    const provider = findProvider(item.providerId);
    if (provider) item.type = provider.type;
    item.rule ??= [];
    if (provider?.type !== 'Captcha') continue;
    if (provider.subType !== 'Default') {
      item.rule = [];
    } else if (!item.rule[0]) {
      return t('applications.validation.captchaRuleRequired');
    }
  }

  // 5) SAML 属性：丢弃未命名的行；nameFormat 不可为空（后端拼断言时会抛异常）
  form.samlAttributes = (form.samlAttributes ?? [])
    .filter((item) => Boolean(item.name))
    .map((item) => ({
      ...item,
      nameFormat: item.nameFormat || 'urn:oasis:names:tc:SAML:2.0:attrname-format:basic',
    }));

  return null;
}

async function onSubmit() {
  if (!ready.value || saving.value) return;
  const id = appId.value;
  const previousKey = savedKey;
  const data = JSON.parse(JSON.stringify(form.value)) as ApplicationDetail;
  const problem = sanitizeForSubmit(data);
  if (problem) {
    message.error(problem);
    return;
  }

  const { config, issues } = normalizeLoginConfig(loginConfig.value);
  if (issues.length) {
    message.error(t('applications.validation.appearanceInvalid', { message: issues.join('; ') }));
    return;
  }
  const appearanceJson = JSON.stringify(config);
  if (appearanceJson.length > MAX_APPEARANCE_LENGTH) {
    message.error(t('applications.validation.appearanceTooLong', { limit: MAX_APPEARANCE_LENGTH }));
    return;
  }
  const legacy = loginConfigToApplicationFields(config, data.loginFormSetting);
  data.loginFormSetting = { ...legacy.loginFormSetting, appearanceJson };
  data.theme = legacy.theme;
  data.logoUrl = config.brand.logoLight;
  data.logoDarkUrl = config.brand.logoDark;

  if (data.providerItems?.some(item => item.type === 'Payment')) data.paymentVersion ??= features.payment?.version;
  saving.value = true;
  try {
    if (id) await updateApplicationApi(data);
    else await addApplicationApi(data);
    // 保存成功后才清除旧缓存；重新生成 Client ID 时旧键也要一起清理。
    clearAppLocalOverride(previousKey);
    if (previousKey !== applicationConfigKey(data)) clearAppLocalOverride(applicationConfigKey(data));
    if (appId.value !== id) return;
    acceptApplication(data, config);
    message.success(id ? t('applications.message.saveSuccess') : t('applications.message.createSuccess'));
    if (!id) await router.push({ name: 'Applications' });
  } catch {
    // 接口已统一提示错误；保留未提交的草稿和上一次成功快照，允许重试。
  } finally {
    saving.value = false;
  }
}

function onReset() {
  if (!ready.value || saving.value) return;
  const { data, config } = JSON.parse(snapshot);
  form.value = data;
  loginConfig.value = config;
  linkGroupName.value = null;
}

/** 复制提示里展示的字段名 */
function copyFieldLabel(field: keyof ApplicationDetail | 'oidc link' | 'saml link') {
  const labels: Record<string, string> = {
    'clientId': t('applications.form.auth.clientId'),
    'clientSecret': t('applications.form.auth.clientSecret'),
    'oidc link': t('applications.form.link.discovery'),
    'saml link': t('applications.form.link.samlMetadata'),
  };
  return labels[String(field)] ?? String(field);
}

function handleCopy(field: keyof ApplicationDetail | 'oidc link' | 'saml link') {
  let value = '';
  if (field === 'oidc link') {
    value = `${window.location.origin}/.well-known/openid-configuration`;
  } else if (field === 'saml link') {
    if (!linkGroupName.value) {
      message.error(t('applications.message.selectGroupFirst'));
      return;
    }
    value = `${samlLink.value}-${linkGroupName.value}`;
  } else {
    value = String(form.value[field] ?? '');
  }
  void navigator.clipboard.writeText(value);
  message.success(t('applications.message.copySuccess', { field: copyFieldLabel(field) }));
}

function handleRegenerate(field: 'clientId' | 'clientSecret') {
  form.value[field] = crypto.randomUUID().replaceAll('-', '');
}

const samlLink = computed(
  () => `${window.location.origin}/api/saml/metadata/${form.value.clientId ?? ''}`,
);
const oidcLink = `${window.location.origin}/.well-known/openid-configuration`;
const oauthLoginLink = computed(
  () => linkGroupName.value ? `${window.location.origin}/auth/login/${linkGroupName.value}` : '',
);
const casLinkGroup = computed(() => {
  const base = window.location.origin;
  const group = linkGroupName.value;
  const clientId = form.value.clientId ?? '';
  return {
    login: group ? `${base}/auth/login-cas/${clientId}-${group}` : '',
    logout: `${base}/auth/logout`,
    proxy: group ? `${base}/cas/${group}/${clientId}/proxy` : '',
    proxyValidate: group ? `${base}/cas/${group}/${clientId}/proxyValidate` : '',
    samlValidate: group ? `${base}/cas/${group}/${clientId}/samlValidate` : '',
    serviceValidate: group ? `${base}/cas/${group}/${clientId}/serviceValidate` : '',
    validate: group ? `${base}/cas/${group}/${clientId}/validate` : '',
  };
});

function downloadMetadata() {
  if (!linkGroupName.value) {
    message.error(t('applications.message.selectGroupFirst'));
    return;
  }
  fetch(`${samlLink.value}-${linkGroupName.value}`)
    .then((response) => {
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return response.blob();
    })
    .then((blob) => {
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = 'metadata.xml';
      document.body.append(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    })
    .catch((error: Error) => {
      message.error(t('applications.message.downloadFailed', { message: error.message }));
    });
}

/** 群组下拉（NTreeSelect 用树，登入群组用扁平名） */
const groupTreeOptions = computed(() =>
  (groupTree.value as any[]).map(function mapGroup(item: any): any {
    return {
      children: item.children?.length ? item.children.map(mapGroup) : undefined,
      id: item.id,
      name: item.name,
    };
  }),
);

/** 直属成员的个人角色按组隔离；仅默认业务角色沿群组路径继承。 */
const groupRoleRows = computed(() => {
  const selected = new Set(form.value.groupIds);
  const rules = new Map((form.value.groupRoleRules ?? []).map((rule) => [rule.groupId, rule]));
  const rows: {
    id: number;
    name: string;
    inheritedFrom?: string;
    rule?: GroupRoleRule;
    options: string[];
  }[] = [];

  function visit(group: Group, ancestors: Group[], inheritedFrom?: string) {
    const path = [...ancestors, group];
    if (group.id && selected.has(group.id)) {
      const rule = rules.get(group.id);
      const local = groupRoleOptions.value[group.id] ?? [];
      const roles = businessRoles([...getInheritedRoles(path), ...local]);
      if (!group.parentId || local.includes(RoleEnum.ADMIN)) roles.push(RoleEnum.ADMIN);
      roles.push(RoleEnum.USER);
      rows.push({
        id: group.id,
        name: path.map((item) => item.name).join(' / '),
        inheritedFrom,
        rule,
        options: roles,
      });
      if (rule) inheritedFrom = group.name;
    }
    group.children?.forEach((child) => visit(child, path, inheritedFrom));
  }
  groupTree.value.forEach((group) => visit(group, []));
  return rows;
});

function setRoleFilter(groupId: number, roles: string[] | null) {
  const rules = form.value.groupRoleRules ??= [];
  const rule = rules.find((item) => item.groupId === groupId);
  if (roles === null) form.value.groupRoleRules = rules.filter((item) => item.groupId !== groupId);
  else if (rule) rule.roles = roles;
  else rules.push({ groupId, roles });
}

const virtualGroupOptions = computed(() =>
  virtualGroups.value.map(({ id, name, rootGroupName }) => ({
    label: `${rootGroupName} / ${name}`,
    value: id,
  })),
);

/** 认证链接使用顶级组织名，虚拟组只提供登录入口，不改动实体组授权。 */
const accessGroupOptions = computed(() => {
  const roots = new Map<number, string>();
  for (const { id, name, parentId } of groupTree.value) {
    if (id && !parentId && form.value.groupIds?.includes(id)) roots.set(id, name);
  }
  const selected = new Set(form.value.virtualGroupIds);
  for (const { id, rootGroupId, rootGroupName } of virtualGroups.value) {
    if (selected.has(id)) roots.set(rootGroupId, rootGroupName);
  }
  return Array.from(roots.values(), (name) => ({ label: name, value: name }));
});

watch(accessGroupOptions, (options) => {
  if (!options.some(({ value }) => value === linkGroupName.value)) {
    linkGroupName.value = options[0]?.value ?? null;
  }
});

/** 应用详情中的已绑定提供商可弥补支付离线时 options 缺失的映射。 */
const knownProviders = computed(() => {
  const merged = new Map<number, Record<string, any>>();
  for (const item of [...detailProviders.value, ...providerOptions.value]) {
    if (item?.id === null || item?.id === undefined) continue;
    const id = Number(item.id);
    merged.set(id, { ...merged.get(id), ...item });
  }
  return [...merged.values()];
});

function providerOptionLabel(item: Record<string, any>) {
  const name = String(item.name || item.displayName || `#${item.id}`);
  return item.type === 'Payment'
    ? `${name} (${t('providers.type.Payment')} · ${item.subType})`
    : `${name} (${item.type})`;
}

const providerSelectOptions = computed(() => {
  const selectedIds = new Set((form.value.providerItems ?? []).map(item => Number(item.providerId)));
  const options = knownProviders.value
    .filter(item => item.type !== 'Payment' || canEditPayment.value || selectedIds.has(Number(item.id)))
    .map((item) => {
      const selected = selectedIds.has(Number(item.id));
      const paymentReadonly = item.type === 'Payment' && !canEditPayment.value;
      return {
        disabled: (item.boundApplicationId != null && item.boundApplicationId !== appId.value)
          || selected
          || paymentReadonly,
        label: providerOptionLabel(item),
        type: item.type,
        value: Number(item.id),
      };
    });
  // 已绑定的支付提供商即使在离线/关闭时没有下拉映射，也必须以可读文案展示，不能退回裸数字 ID。
  for (const item of form.value.providerItems ?? []) {
    const id = Number(item.providerId);
    if (!Number.isFinite(id) || options.some(option => option.value === id)) continue;
    const isPayment = item.type === 'Payment'
      || knownProviders.value.some(provider => Number(provider.id) === id && provider.type === 'Payment');
    if (!isPayment) continue;
    options.push({
      disabled: true,
      label: t('applications.form.provider.paymentProviderFallback', { id }),
      type: 'Payment',
      value: id,
    });
  }
  return options;
});

const hasReadonlyPaymentProvider = computed(() => {
  if (!userStore.isPlatformAdmin || canEditPayment.value) return false;
  return (form.value.providerItems ?? []).some(item => item.type === 'Payment'
    || knownProviders.value.some(provider => Number(provider.id) === Number(item.providerId) && provider.type === 'Payment'));
});

// Provider 规则矩阵与登录方式表含译文，切换语言时需要重建
const providerRuleMap = computed(() => getProviderRule(t));
const loginMethodMap = computed(() => getLoginMethod(t));

const loginMethodOptions = computed(() =>
  Object.keys(loginMethodMap.value).map((key) => ({
    disabled: (form.value.loginMethods ?? []).some((item) => item.name === key),
    label: loginMethodMap.value[key]?.label ?? key,
    value: key,
  })),
);

const certSelectOptions = computed(() =>
  certOptions.value.map((item) => ({ ...item, value: Number(item.id) })),
);

function findProvider(providerId: null | number) {
  return knownProviders.value.find(
    (item) => Number(item.id) === Number(providerId),
  );
}

function providerRules(providerId: null | number) {
  const provider = findProvider(providerId);
  const typeName = provider ? String(provider.type) : '';
  const subTypeName = provider ? String(provider.subType) : '';
  const rule =
    typeName && subTypeName ? providerRuleMap.value[typeName]?.[subTypeName] : undefined;
  return rule ?? { multiple: false, options: [] };
}

function handleProviderItemUpdate(value: number, index: number) {
  const item = form.value.providerItems?.[index];
  if (!item) return;
  const provider = findProvider(value);
  item.providerId = value;
  item.type = provider?.type as string;
  item.rule = [];
}

/** 表单预览用：把选中的 Provider 组装进应用对象 */
const previewApplication = computed<ApplicationDetail>(() => {
  const ids = new Set((form.value.providerItems ?? []).map((item) => Number(item.providerId)));
  return {
    ...form.value,
    logoUrl: loginConfig.value.brand.logoLight,
    logoDarkUrl: loginConfig.value.brand.logoDark,
    loginMethods: (form.value.loginMethods ?? []).filter((item) => Boolean(item.name)),
    providers: providerOptions.value.filter((item) =>
      item.type !== 'Payment' && ids.has(Number(item.id)),
    ) as any,
  };
});
</script>

<template>
  <AppPage :title="appId ? t('applications.form.editTitle') : t('applications.form.addTitle')">
    <template #extra>
      <NButton @click="router.back()">{{ t('applications.actions.back') }}</NButton>
    </template>

    <NGrid cols="1" responsive="screen">
      <NGridItem>
        <NCard>
          <NResult v-if="loadFailed" status="error" :title="t('applications.message.loadFailed')">
            <template #footer>
              <NButton @click="retryCount++">{{ t('applications.actions.retry') }}</NButton>
            </template>
          </NResult>
          <NSpin v-else-if="!ready" />
          <NForm v-else :disabled="saving" label-placement="left" label-width="150">
            <NTabs animated :inert="saving" type="line">
              <!-- 基础信息 -->
              <NTabPane name="basicSetting" :tab="t('applications.form.tabs.basic')">
                <NFormItem :label="t('applications.form.basic.appName')">
                  <NInput v-model:value="form.name" />
                </NFormItem>
                <NFormItem :label="t('applications.form.basic.displayName')">
                  <NInput v-model:value="form.displayName" />
                </NFormItem>
                <NFormItem :label="t('applications.form.basic.thumbnail')">
                  <NInput v-model:value="form.faviconUrl" />
                </NFormItem>
                <NFormItem :label="t('applications.form.basic.thumbnailPreview')">
                  <img v-if="form.faviconUrl" :src="form.faviconUrl" style="height: 50px" />
                </NFormItem>
                <NFormItem :label="t('applications.form.basic.logo')">
                  <NInput v-model:value="loginConfig.brand.logoLight" />
                </NFormItem>
                <NFormItem :label="t('applications.form.basic.logoPreview')">
                  <img v-if="loginConfig.brand.logoLight" :src="loginConfig.brand.logoLight" style="height: 50px" />
                </NFormItem>
                <NFormItem :label="t('applications.form.basic.darkLogo')">
                  <NInput v-model:value="loginConfig.brand.logoDark" />
                </NFormItem>
                <NFormItem :label="t('applications.form.basic.darkLogoPreview')">
                  <img v-if="loginConfig.brand.logoDark" :src="loginConfig.brand.logoDark" style="height: 50px" />
                </NFormItem>
                <NFormItem
                  :label="t('applications.form.basic.availableGroups')"
                  :feedback="t('applications.form.basic.availableGroupsHint')"
                  :required="!userStore.isPlatformAdmin && !virtualGroupOptions.length"
                >
                  <NTreeSelect
                    v-model:value="form.groupIds"
                    children-field="children"
                    default-expand-all
                    key-field="id"
                    label-field="name"
                    multiple
                    :options="groupTreeOptions"
                  />
                </NFormItem>
                <NFormItem
                  :label="t('applications.form.basic.availableVirtualGroups')"
                  :feedback="t('applications.form.basic.availableVirtualGroupsHint')"
                >
                  <NSelect
                    v-model:value="form.virtualGroupIds"
                    clearable
                    filterable
                    multiple
                    :disabled="!virtualGroupOptions.length && !form.virtualGroupIds?.length"
                    :options="virtualGroupOptions"
                    :placeholder="virtualGroupOptions.length ? t('applications.form.basic.virtualGroupPlaceholder') : t('common.none')"
                  />
                </NFormItem>
                <NFormItem
                  v-if="groupRoleRows.length"
                  :label="t('applications.form.basic.roleFilter')"
                  :feedback="t('applications.form.basic.roleFilterHint')"
                >
                  <div class="group-roles">
                    <div
                      v-for="{ id, name, rule, options, inheritedFrom } in groupRoleRows"
                      :key="id"
                      class="group-roles__row"
                      role="group"
                      :aria-label="name"
                    >
                      <NFlex align="center" :size="10">
                        <NSwitch
                          size="small"
                          :aria-label="t('applications.form.basic.roleFilterLabel', { group: name })"
                          :value="!!rule"
                          @update:value="setRoleFilter(id, $event ? [] : null)"
                        />
                        <NText strong>{{ name }}</NText>
                        <NText v-if="rule" :type="rule.roles.length ? 'success' : 'error'">
                          {{ rule.roles.length ? t('applications.form.basic.roleFilterCount', { count: rule.roles.length }) : t('applications.form.basic.roleFilterBlocked') }}
                        </NText>
                        <span v-else class="app-hint">
                          {{ inheritedFrom ? t('applications.form.basic.roleFilterInherited', { group: inheritedFrom }) : t('applications.form.basic.roleFilterNone') }}
                        </span>
                      </NFlex>
                      <NCheckboxGroup
                        :value="rule?.roles ?? []"
                        @update:value="setRoleFilter(id, $event.map(String))"
                      >
                        <NFlex :size="[20, 8]">
                          <NCheckbox v-for="role in options" :key="role" :value="role" :label="role" />
                        </NFlex>
                      </NCheckboxGroup>
                    </div>
                  </div>
                </NFormItem>
              </NTabPane>

              <!-- 认证信息 -->
              <NTabPane name="authSetting" :tab="t('applications.form.tabs.auth')">
                <NFormItem :label="t('applications.form.auth.clientId')">
                  <NInputGroup>
                    <NInput readonly v-model:value="form.clientId" />
                    <NButton @click="handleCopy('clientId')">
                      <template #icon><AppIcon icon="copy" /></template>
                    </NButton>
                    <NPopconfirm @positive-click="handleRegenerate('clientId')">
                      <template #trigger>
                        <NButton>{{ t('applications.actions.regenerate') }}</NButton>
                      </template>
                      {{ t('applications.confirm.regenerateClientId') }}
                    </NPopconfirm>
                  </NInputGroup>
                </NFormItem>
                <NFormItem :label="t('applications.form.auth.clientSecret')">
                  <NInputGroup>
                    <NInput readonly v-model:value="form.clientSecret" />
                    <NButton @click="handleCopy('clientSecret')">
                      <template #icon><AppIcon icon="copy" /></template>
                    </NButton>
                    <NPopconfirm @positive-click="handleRegenerate('clientSecret')">
                      <template #trigger>
                        <NButton>{{ t('applications.actions.regenerate') }}</NButton>
                      </template>
                      {{ t('applications.confirm.regenerateClientSecret') }}
                    </NPopconfirm>
                  </NInputGroup>
                </NFormItem>
                <NFormItem :label="t('applications.form.auth.authorizeConfirm')">
                  <NSwitch v-model:value="form.enableAuthorizeConfirm" />
                </NFormItem>
                <NFormItem :label="t('applications.form.auth.failLoginLimit')">
                  <NInputNumber v-model:value="form.failLoginLimit">
                    <template #suffix>{{ t('applications.unit.attempts') }}</template>
                  </NInputNumber>
                </NFormItem>
                <NFormItem :label="t('applications.form.auth.failLoginWait')">
                  <NInputNumber v-model:value="form.failLoginForzenMinute">
                    <template #suffix>{{ t('applications.unit.minutes') }}</template>
                  </NInputNumber>
                </NFormItem>
                <NFormItem
                  :label="t('applications.form.auth.redirectUri')"
                  :feedback="t('applications.form.auth.redirectHint')"
                >
                  <NDynamicInput v-model:value="form.redirectUrls" />
                </NFormItem>
                <NFormItem :label="t('applications.form.auth.samlAudience')">
                  <NDynamicInput v-model:value="form.samlAudiences" />
                </NFormItem>
                <NFormItem
                  :label="t('applications.form.auth.samlRedirect')"
                  :feedback="t('applications.form.auth.samlRedirectHint')"
                >
                  <NDynamicInput
                    v-model:value="form.samlRedirects"
                    :on-create="() => ({ issuer: '', redirectUrl: '' })"
                  >
                    <template #default="{ value }">
                      <NInput v-model:value="value.issuer" placeholder="Issuer" />
                      <NInput v-model:value="value.redirectUrl" placeholder="Redirect URL" />
                    </template>
                  </NDynamicInput>
                </NFormItem>
                <NFormItem :label="t('applications.form.auth.samlAttributes')" style="overflow: auto">
                  <NDynamicInput
                    v-model:value="form.samlAttributes"
                    :on-create="
                      () => ({
                        name: '',
                        nameFormat: 'urn:oasis:names:tc:SAML:2.0:attrname-format:basic',
                        value: '',
                      })
                    "
                    style="min-width: 800px"
                  >
                    <template #default="{ value }">
                      <NInputGroup>
                        <NInput v-model:value="value.name" placeholder="name" style="width: 40%" />
                        <NSelect
                          v-model:value="value.nameFormat"
                          :options="samlNameFormats"
                          placeholder="nameFormat"
                          style="width: 20%"
                        />
                        <NInput v-model:value="value.value" placeholder="value" style="width: 40%" />
                      </NInputGroup>
                    </template>
                  </NDynamicInput>
                </NFormItem>
                <NFormItem :label="t('applications.form.auth.scopes')">
                  <NSelect v-model:value="form.scopes" multiple tag :options="scopeOptions" />
                </NFormItem>
                <NFormItem :label="t('applications.form.auth.tokenExpired')">
                  <NInputNumber
                    v-model:value="form.expiredSecond"
                    :default-value="168 * 3600"
                    :format="(value: null | number) => ((value ?? 0) / 3600).toString()"
                    :parse="(value: string) => Number.parseInt(value) * 3600"
                    :step="3600"
                  >
                    <template #suffix>{{ t('applications.unit.hours') }}</template>
                  </NInputNumber>
                </NFormItem>
                <NFormItem :label="t('applications.form.auth.accessExpired')">
                  <NInputNumber
                    v-model:value="form.accessExpiredSecond"
                    :default-value="2 * 60"
                    :format="(value: null | number) => ((value ?? 0) / 60).toString()"
                    :parse="(value: string) => Number.parseInt(value) * 60"
                    :step="60"
                  >
                    <template #suffix>{{ t('applications.unit.minutes') }}</template>
                  </NInputNumber>
                </NFormItem>
                <NFormItem :label="t('applications.form.auth.samlResponseCompress')">
                  <NSwitch v-model:value="form.samlResponseCompress" />
                </NFormItem>
                <NFormItem :label="t('applications.form.auth.samlEncrypt')">
                  <NSwitch v-model:value="form.samlEncrypt" />
                </NFormItem>
                <NFormItem :label="t('applications.form.auth.certificate')">
                  <NSelect
                    v-model:value="form.certId"
                    label-field="name"
                    :options="certSelectOptions"
                    :render-label="renderCertLabel"
                  />
                </NFormItem>
              </NTabPane>

              <!-- 认证链接 -->
              <NTabPane name="authLink" :tab="t('applications.form.tabs.authLink')">
                <NFormItem :label="t('applications.form.link.loginGroup')">
                  <NSelect
                    v-model:value="linkGroupName"
                    :disabled="!accessGroupOptions.length"
                    :options="accessGroupOptions"
                    :placeholder="t('common.none')"
                    style="width: 240px"
                  />
                </NFormItem>
                <NFormItem :label="t('applications.form.link.oauthLoginLink')">
                  <NInput readonly :value="oauthLoginLink" />
                </NFormItem>
                <NFormItem :label="t('applications.form.link.discovery')">
                  <NInputGroup>
                    <NInput readonly :value="oidcLink" />
                    <NButton @click="handleCopy('oidc link')">
                      <template #icon><AppIcon icon="copy" /></template>
                    </NButton>
                  </NInputGroup>
                </NFormItem>
                <NFormItem :label="t('applications.form.link.samlMetadata')">
                  <NInputGroup>
                    <NInput readonly :value="linkGroupName ? `${samlLink}-${linkGroupName}` : ''" />
                    <NButton :disabled="!linkGroupName" @click="handleCopy('saml link')">
                      <template #icon><AppIcon icon="copy" /></template>
                    </NButton>
                    <NButton :disabled="!linkGroupName" @click="downloadMetadata">
                      <template #icon><AppIcon icon="download" /></template>
                    </NButton>
                  </NInputGroup>
                </NFormItem>
                <NFormItem :label="t('applications.form.link.casLogin')">
                  <NInput readonly :value="casLinkGroup.login" />
                </NFormItem>
                <NFormItem :label="t('applications.form.link.casLogout')">
                  <NInput readonly :value="casLinkGroup.logout" />
                </NFormItem>
                <NFormItem :label="t('applications.form.link.casValidate')">
                  <NInput readonly :value="casLinkGroup.validate" />
                </NFormItem>
                <NFormItem :label="t('applications.form.link.casServiceValidate')">
                  <NInput readonly :value="casLinkGroup.serviceValidate" />
                </NFormItem>
                <NFormItem :label="t('applications.form.link.casProxyValidate')">
                  <NInput readonly :value="casLinkGroup.proxyValidate" />
                </NFormItem>
                <NFormItem :label="t('applications.form.link.casProxy')">
                  <NInput readonly :value="casLinkGroup.proxy" />
                </NFormItem>
                <NFormItem :label="t('applications.form.link.casSamlValidate')">
                  <NInput readonly :value="casLinkGroup.samlValidate" />
                </NFormItem>
              </NTabPane>

              <!-- 提供商与表单 -->
              <NTabPane name="providerAndForm" :tab="t('applications.form.tabs.provider')">
                <NFormItem :label="t('applications.form.provider.loginMethods')" style="overflow: auto">
                  <NDynamicInput
                    v-model:value="form.loginMethods"
                    :on-create="() => ({ name: null, rule: '' })"
                    show-sort-button
                    style="min-width: 800px"
                  >
                    <template #default="{ value }">
                      <NSelect
                        v-model:value="value.name"
                        :options="loginMethodOptions"
                        :placeholder="t('applications.form.provider.loginMethodPlaceholder')"
                      />
                      <NSelect
                        v-if="value.name && loginMethodMap[value.name]?.rule"
                        :value="value.rule === 'all' ? '' : value.rule ?? ''"
                        @update:value="value.rule = $event"
                        :options="loginMethodMap[value.name]?.rule ?? []"
                        :placeholder="t('applications.form.provider.rulePlaceholder')"
                      />
                    </template>
                  </NDynamicInput>
                </NFormItem>
                <NFormItem :label="t('applications.form.provider.providerList')" style="overflow: auto">
                  <NDynamicInput
                    v-model:value="form.providerItems"
                    :on-create="() => ({ providerId: null, rule: [], type: '' })"
                    show-sort-button
                    style="min-width: 800px"
                  >
                    <template #default="{ value, index }">
                      <NSelect
                        :options="providerSelectOptions"
                        :placeholder="t('applications.form.provider.providerPlaceholder')"
                        style="width: 40%"
                        :value="value.providerId"
                        @update:value="(val) => handleProviderItemUpdate(Number(val), index)"
                      />
                      <NInput
                        disabled
                        :placeholder="t('applications.form.provider.typePlaceholder')"
                        style="width: 20%"
                        v-model:value="value.type"
                      />
                      <NSelect
                        :disabled="providerRules(value.providerId).options.length === 0"
                        :multiple="providerRules(value.providerId).multiple"
                        :options="providerRules(value.providerId).options"
                        :placeholder="providerRules(value.providerId).options.length
                          ? t('applications.form.provider.rulePlaceholder')
                          : t('applications.form.provider.ruleNotRequired')"
                        style="width: 40%"
                        :value="
                          providerRules(value.providerId).multiple
                            ? value.rule
                            : value.rule?.[0]
                        "
                        @update:value="
                          (val) => {
                            value.rule = providerRules(value.providerId).multiple
                              ? (val as string[])
                              : ([val] as string[]);
                          }
                        "
                      />
                    </template>
                  </NDynamicInput>
                </NFormItem>
                <NAlert
                  v-if="hasReadonlyPaymentProvider" class="payment-offline-hint"
                  type="warning" :bordered="false"
                >
                  {{ t('applications.form.provider.paymentProviderReadonly') }}
                </NAlert>
              </NTabPane>

              <!-- 主题与个性化：登录页外观（逐应用），左表单 + 右实时预览 -->
              <NTabPane name="themeAndCustom" :tab="t('applications.form.tabs.theme')">
                <LoginConfigEditor
                  v-model="loginConfig"
                  :application="previewApplication"
                  :group-name="linkGroupName"
                />
              </NTabPane>
            </NTabs>

            <div class="form-actions">
              <NButton :disabled="saving" @click="onReset">{{ t('common.reset') }}</NButton>
              <NButton :loading="saving" type="primary" @click="onSubmit">{{ t('common.submit') }}</NButton>
            </div>
          </NForm>
        </NCard>
      </NGridItem>
    </NGrid>
  </AppPage>
</template>

<style scoped>
.group-roles {
  width: 100%;
  overflow-wrap: anywhere;
  border: 1px solid var(--app-border);
  border-radius: 6px;
}
.group-roles__row {
  display: grid;
  gap: 10px;
  padding: 12px 16px;
}
.group-roles__row + .group-roles__row {
  border-top: 1px solid var(--app-border);
}
.payment-offline-hint {
  margin-bottom: 12px;
}
</style>
