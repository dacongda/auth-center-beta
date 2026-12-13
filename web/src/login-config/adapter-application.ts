import type { ApplicationDetail, LoginFormSetting } from '@/types/models';

import type { LoginConfig, LoginConfigPatch } from './types';

import { themeColor } from '@/utils/color';
import { parseInlineStyle } from '@/utils/theme';

/** 后端「登录面板规则」→ 面板位置 */
function toPanelSide(rule?: null | string): LoginConfigPatch['layout'] {
  if (rule === 'left' || rule === 'right' || rule === 'center') {
    return { mode: rule };
  }
  return undefined;
}

function toNumber(value: null | string | undefined): number | undefined {
  if (value === undefined || value === null || value === '') return undefined;
  const parsed = Number.parseFloat(value);
  return Number.isNaN(parsed) ? undefined : parsed;
}

/**
 * 后端已下发的既有字段 → 登录配置补丁（legacy 适配器）。
 *
 * 这是「老数据平滑迁移」的桥：应用编辑页里保存的 loginFormSetting/theme/logo
 * 仍然生效，被转换成结构化配置后参与分层合并。
 * 对未保存过完整外观的应用，继续读取这些字段。
 */
export function applicationToLoginConfigPatch(
  application?: ApplicationDetail | null,
): LoginConfigPatch {
  if (!application) return {};

  const setting = application.loginFormSetting;
  const patch: LoginConfigPatch = {};

  const layout = toPanelSide(setting?.loginPanel?.rule);
  if (layout) patch.layout = layout;

  if (application.theme) {
    patch.theme = {
      // 后端历史上用过空格写法（hsl(212 100% 45%)），这里统一归一化
      primaryColor: themeColor(application.theme.primaryColor) ?? undefined,
      radius: toNumber(application.theme.radius),
    };
  }

  if (application.logoUrl != null || application.logoDarkUrl != null) {
    patch.brand = {
      logoDark: application.logoDarkUrl ?? undefined,
      logoLight: application.logoUrl ?? undefined,
    };
  }

  if (setting) {
    const logoRule = setting.formLogo?.rule;
    const panelLogoRule =
      logoRule === 'all' || logoRule === 'side-only' || logoRule === 'top-only'
        ? logoRule
        : undefined;

    patch.form = {
      buttonStyle: setting.loginButton?.style ?? undefined,
      inputStyle: setting.input?.style ?? undefined,
    };
    patch.thirdParty = {
      style: setting.thirdPartLogin?.style ?? undefined,
      visible: setting.thirdPartLogin?.visible ?? undefined,
    };
    patch.brand = {
      ...patch.brand,
      panelLogoRule,
      panelLogoVisible: setting.formLogo?.visible ?? undefined,
    };
    patch.legacy = {
      backgroundStyle: setting.loginBackground?.style ?? undefined,
      panelStyle: setting.loginPanel?.style ?? undefined,
    };
  }

  return patch;
}

/**
 * 登录配置 → 后端既有字段（反向适配）。
 *
 * 同步旧版和后台外壳需要的值；没有对应控件的旧样式、规则、显隐保持原值。
 */
export function loginConfigToApplicationFields(config: LoginConfig, previous?: LoginFormSetting | null): {
  loginFormSetting: LoginFormSetting;
  theme: { primaryColor: string; radius: string };
} {
  return {
    loginFormSetting: {
      formLogo: {
        rule: config.brand.panelLogoRule,
        style: previous?.formLogo?.style ?? '',
        visible: config.brand.panelLogoVisible,
      },
      input: {
        rule: previous?.input?.rule ?? '',
        style: config.form.inputStyle,
        visible: previous?.input?.visible ?? true,
      },
      loginBackground: {
        rule: previous?.loginBackground?.rule ?? '',
        style: config.legacy.backgroundStyle,
        visible: previous?.loginBackground?.visible ?? true,
      },
      loginButton: {
        rule: previous?.loginButton?.rule ?? '',
        style: config.form.buttonStyle,
        visible: previous?.loginButton?.visible ?? true,
      },
      loginPanel: {
        rule: config.layout.mode,
        style: config.legacy.panelStyle,
        visible: previous?.loginPanel?.visible ?? true,
      },
      thirdPartLogin: {
        rule: previous?.thirdPartLogin?.rule ?? '',
        style: config.thirdParty.style,
        visible: config.thirdParty.visible,
      },
    },
    theme: {
      primaryColor: config.theme.primaryColor,
      radius: String(config.theme.radius),
    },
  };
}

/** 配置里的 legacy 样式串 → 可直接绑定的 style 对象 */
export function legacyStyleObject(style: string): Record<string, string> {
  return parseInlineStyle(style);
}
