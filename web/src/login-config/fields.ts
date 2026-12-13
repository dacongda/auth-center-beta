import type { LoginMethodKey } from './types';

/** 配置器的控件类型（新加配置项只需在 fields.ts 里加一行描述） */
export type ConfigFieldKind =
  | 'array-select'
  | 'color'
  | 'number'
  | 'select'
  | 'switch'
  | 'text'
  | 'textarea';

/** 下拉选项：labelKey 指向 `loginConfig.options.*`，由渲染层 t() */
export interface ConfigFieldOption {
  labelKey: string;
  value: number | string;
}

/** 数组值选项（登录方式顺序）：labelKey 是带占位符的模板，见 METHOD_ORDER_LABEL_KEY */
export interface ConfigFieldArrayOption {
  labelKey: string;
  value: LoginMethodKey[];
}

export interface ConfigFieldDescriptor {
  path: string;
  labelKey: string;
  kind: ConfigFieldKind;
  hintKey?: string;
  max?: number;
  min?: number;
  options?: ConfigFieldOption[];
  arrayOptions?: ConfigFieldArrayOption[];
  step?: number;
  unit?: string;
}

export interface ConfigGroupDescriptor {
  key: string;
  labelKey: string;
  hintKey?: string;
  fields: ConfigFieldDescriptor[];
}

/**
 * 各登录方式的文案 key（`loginConfig.methods.*`）。
 * 「方式顺序」下拉的每个选项按顺序逐段 t() 后拼进模板。
 */
export const METHOD_LABEL_KEYS: Record<LoginMethodKey, string> = {
  code: 'loginConfig.methods.code',
  passkey: 'loginConfig.methods.passkey',
  password: 'loginConfig.methods.password',
};

/** 「方式顺序」选项的文案模板：`{m1} → {m2} → {m3}`，渲染层用 methods.* 的译文填充 */
const METHOD_ORDER_LABEL_KEY = 'loginConfig.editor.methodOrderOption';

/** 生成登录方式顺序的所有排列（3! = 6 种），供下拉直接选择 */
function methodOrderOptions(): ConfigFieldArrayOption[] {
  const keys: LoginMethodKey[] = ['password', 'code', 'passkey'];
  const result: LoginMethodKey[][] = [];
  const walk = (rest: LoginMethodKey[], prefix: LoginMethodKey[]) => {
    if (rest.length === 0) {
      result.push(prefix);
      return;
    }
    rest.forEach((item, index) => {
      walk(
        [...rest.slice(0, index), ...rest.slice(index + 1)],
        [...prefix, item],
      );
    });
  };
  walk(keys, []);
  return result.map((order) => ({
    labelKey: METHOD_ORDER_LABEL_KEY,
    value: order,
  }));
}

const sizeOptions: ConfigFieldOption[] = [
  { labelKey: 'loginConfig.options.small', value: 'small' },
  { labelKey: 'loginConfig.options.medium', value: 'medium' },
  { labelKey: 'loginConfig.options.large', value: 'large' },
];

/**
 * 配置器表单描述。
 * 左侧面板完全由本文件驱动：新增/调整配置项只改这里与 defaults/schema/to-css-vars。
 * 文案一律存 i18n key（labelKey / hintKey / options[].labelKey），由渲染层 t()。
 */
export const CONFIG_GROUPS: ConfigGroupDescriptor[] = [
  {
    fields: [
      {
        kind: 'select',
        labelKey: 'loginConfig.fields.layoutMode',
        options: [
          { labelKey: 'loginConfig.options.left', value: 'left' },
          { labelKey: 'loginConfig.options.center', value: 'center' },
          { labelKey: 'loginConfig.options.right', value: 'right' },
        ],
        path: 'layout.mode',
      },
      {
        hintKey: 'loginConfig.hints.divider',
        kind: 'select',
        labelKey: 'loginConfig.fields.divider',
        options: [
          { labelKey: 'loginConfig.options.none', value: 'none' },
          { labelKey: 'loginConfig.options.dividerLine', value: 'line' },
          { labelKey: 'loginConfig.options.dividerGradient', value: 'gradient' },
          { labelKey: 'loginConfig.options.dividerGlow', value: 'glow' },
        ],
        path: 'layout.divider',
      },
      { kind: 'switch', labelKey: 'loginConfig.fields.asideVisible', path: 'layout.asideVisible' },
      {
        kind: 'number', labelKey: 'loginConfig.fields.asideGutter', path: 'layout.asideGutter',
        min: 0, max: 400, step: 8, unit: 'px',
      },
      {
        hintKey: 'loginConfig.hints.asideWidth',
        kind: 'number',
        labelKey: 'loginConfig.fields.asideWidth',
        max: 2000,
        min: 0,
        path: 'layout.asideWidth',
        step: 20,
        unit: 'px',
      },
      {
        kind: 'number',
        labelKey: 'loginConfig.fields.panelWidth',
        max: 2000,
        min: 240,
        path: 'layout.panelWidth',
        unit: 'px',
      },
      {
        hintKey: 'loginConfig.hints.panelGutter',
        kind: 'number',
        labelKey: 'loginConfig.fields.panelGutter',
        max: 400,
        min: 0,
        path: 'layout.panelGutter',
        step: 8,
        unit: 'px',
      },
      {
        kind: 'number',
        labelKey: 'loginConfig.fields.panelMaxWidth',
        max: 1600,
        min: 200,
        path: 'layout.panelMaxWidth',
        unit: 'px',
      },
      {
        kind: 'number',
        labelKey: 'loginConfig.fields.panelPadding',
        max: 120,
        min: 0,
        path: 'layout.panelPadding',
        unit: 'px',
      },
      {
        kind: 'number',
        labelKey: 'loginConfig.fields.panelRadius',
        max: 80,
        min: 0,
        path: 'layout.panelRadius',
        unit: 'px',
      },
      {
        kind: 'select',
        labelKey: 'loginConfig.fields.panelShadow',
        options: [
          { labelKey: 'loginConfig.options.none', value: 'none' },
          { labelKey: 'loginConfig.options.small', value: 'sm' },
          { labelKey: 'loginConfig.options.medium', value: 'md' },
          { labelKey: 'loginConfig.options.large', value: 'lg' },
        ],
        path: 'layout.panelShadow',
      },
      {
        kind: 'number',
        labelKey: 'loginConfig.fields.layoutGap',
        max: 400,
        min: 0,
        path: 'layout.gap',
        unit: 'px',
      },
      {
        hintKey: 'loginConfig.hints.breakpoint',
        kind: 'number',
        labelKey: 'loginConfig.fields.breakpoint',
        max: 2400,
        min: 320,
        path: 'layout.breakpoint',
        step: 20,
        unit: 'px',
      },
    ],
    key: 'layout',
    labelKey: 'loginConfig.groups.layout',
  },
  {
    fields: [
      {
        kind: 'select',
        labelKey: 'loginConfig.fields.backgroundType',
        options: [
          { labelKey: 'loginConfig.options.solid', value: 'color' },
          { labelKey: 'loginConfig.options.gradient', value: 'gradient' },
          { labelKey: 'loginConfig.options.image', value: 'image' },
        ],
        path: 'background.type',
      },
      {
        hintKey: 'loginConfig.hints.backgroundColor',
        kind: 'color',
        labelKey: 'loginConfig.fields.backgroundColor',
        path: 'background.color',
      },
      {
        hintKey: 'loginConfig.hints.backgroundGradient',
        kind: 'text',
        labelKey: 'loginConfig.fields.backgroundGradient',
        path: 'background.gradient',
      },
      {
        hintKey: 'loginConfig.hints.backgroundImageUrl',
        kind: 'text',
        labelKey: 'loginConfig.fields.backgroundImageUrl',
        path: 'background.imageUrl',
      },
      {
        kind: 'select',
        labelKey: 'loginConfig.fields.imageFit',
        options: [
          { labelKey: 'loginConfig.options.cover', value: 'cover' },
          { labelKey: 'loginConfig.options.contain', value: 'contain' },
          { labelKey: 'loginConfig.options.auto', value: 'auto' },
        ],
        path: 'background.imageFit',
      },
      {
        kind: 'text',
        labelKey: 'loginConfig.fields.imagePosition',
        path: 'background.imagePosition',
      },
      {
        kind: 'number',
        labelKey: 'loginConfig.fields.backgroundBlur',
        max: 64,
        min: 0,
        path: 'background.blur',
        unit: 'px',
      },
      {
        hintKey: 'loginConfig.hints.overlayColor',
        kind: 'color',
        labelKey: 'loginConfig.fields.overlayColor',
        path: 'background.overlay',
      },
    ],
    key: 'background',
    labelKey: 'loginConfig.groups.background',
  },
  {
    fields: [
      { kind: 'switch', labelKey: 'loginConfig.fields.brandNameVisible', path: 'brand.nameVisible' },
      {
        kind: 'switch',
        labelKey: 'loginConfig.fields.brandSubtitleVisible',
        path: 'brand.subtitleVisible',
      },
      {
        kind: 'switch',
        labelKey: 'loginConfig.fields.brandLogoVisible',
        path: 'brand.logoVisible',
      },
      { kind: 'text', labelKey: 'loginConfig.fields.logoLight', path: 'brand.logoLight' },
      { kind: 'text', labelKey: 'loginConfig.fields.logoDark', path: 'brand.logoDark' },
      {
        kind: 'number',
        labelKey: 'loginConfig.fields.logoHeight',
        max: 400,
        min: 8,
        path: 'brand.logoHeight',
        unit: 'px',
      },
      {
        kind: 'switch',
        labelKey: 'loginConfig.fields.panelLogoVisible',
        path: 'brand.panelLogoVisible',
      },
      {
        kind: 'select',
        labelKey: 'loginConfig.fields.panelLogoRule',
        options: [
          { labelKey: 'loginConfig.options.both', value: 'all' },
          { labelKey: 'loginConfig.options.asideOnly', value: 'side-only' },
          { labelKey: 'loginConfig.options.panelOnly', value: 'top-only' },
        ],
        path: 'brand.panelLogoRule',
      },
      {
        kind: 'number',
        labelKey: 'loginConfig.fields.panelLogoHeight',
        max: 400,
        min: 8,
        path: 'brand.panelLogoHeight',
        unit: 'px',
      },
    ],
    key: 'brand',
    labelKey: 'loginConfig.groups.brand',
  },
  {
    fields: [
      { kind: 'color', labelKey: 'loginConfig.fields.primaryColor', path: 'theme.primaryColor' },
      {
        kind: 'number',
        labelKey: 'loginConfig.fields.themeRadius',
        max: 4,
        min: 0,
        path: 'theme.radius',
        step: 0.1,
        unit: 'rem',
      },
      {
        hintKey: 'loginConfig.hints.fontFamily',
        kind: 'text',
        labelKey: 'loginConfig.fields.fontFamily',
        path: 'theme.fontFamily',
      },
    ],
    key: 'theme',
    labelKey: 'loginConfig.groups.theme',
  },
  {
    fields: [
      {
        kind: 'switch',
        labelKey: 'loginConfig.fields.tabsVisible',
        path: 'form.tabsVisible',
      },
      {
        kind: 'switch',
        labelKey: 'loginConfig.fields.showTabsIfSingle',
        path: 'form.showTabsIfSingle',
      },
      {
        kind: 'select',
        labelKey: 'loginConfig.fields.tabsStyle',
        options: [
          { labelKey: 'loginConfig.options.line', value: 'line' },
          { labelKey: 'loginConfig.options.bar', value: 'bar' },
          { labelKey: 'loginConfig.options.segment', value: 'segment' },
        ],
        path: 'form.tabsStyle',
      },
      { kind: 'switch', labelKey: 'loginConfig.fields.showLabels', path: 'form.showLabels' },
      {
        kind: 'select',
        labelKey: 'loginConfig.fields.labelPlacement',
        options: [
          { labelKey: 'loginConfig.options.top', value: 'top' },
          { labelKey: 'loginConfig.options.left', value: 'left' },
        ],
        path: 'form.labelPlacement',
      },
      {
        kind: 'select',
        labelKey: 'loginConfig.fields.inputSize',
        options: sizeOptions,
        path: 'form.inputSize',
      },
      {
        kind: 'number',
        labelKey: 'loginConfig.fields.inputRadius',
        max: 80,
        min: 0,
        path: 'form.inputRadius',
        unit: 'px',
      },
      {
        hintKey: 'loginConfig.hints.inputHeight',
        kind: 'number',
        labelKey: 'loginConfig.fields.inputHeight',
        max: 200,
        min: 0,
        path: 'form.inputHeight',
        unit: 'px',
      },
      {
        kind: 'select',
        labelKey: 'loginConfig.fields.buttonSize',
        options: sizeOptions,
        path: 'form.buttonSize',
      },
      {
        kind: 'select',
        labelKey: 'loginConfig.fields.buttonType',
        options: [
          { labelKey: 'loginConfig.options.primary', value: 'primary' },
          { labelKey: 'loginConfig.options.default', value: 'default' },
          { labelKey: 'loginConfig.options.tertiary', value: 'tertiary' },
        ],
        path: 'form.buttonType',
      },
      {
        kind: 'number',
        labelKey: 'loginConfig.fields.buttonRadius',
        max: 80,
        min: 0,
        path: 'form.buttonRadius',
        unit: 'px',
      },
      { kind: 'switch', labelKey: 'loginConfig.fields.buttonBlock', path: 'form.buttonBlock' },
      {
        hintKey: 'loginConfig.hints.inputStyle',
        kind: 'textarea',
        labelKey: 'loginConfig.fields.inputStyle',
        path: 'form.inputStyle',
      },
      {
        hintKey: 'loginConfig.hints.buttonStyle',
        kind: 'textarea',
        labelKey: 'loginConfig.fields.buttonStyle',
        path: 'form.buttonStyle',
      },
    ],
    key: 'form',
    labelKey: 'loginConfig.groups.form',
  },
  {
    fields: [
      {
        kind: 'switch',
        labelKey: 'loginConfig.fields.enablePassword',
        path: 'methods.enabled.password',
      },
      { kind: 'switch', labelKey: 'loginConfig.fields.enableCode', path: 'methods.enabled.code' },
      {
        kind: 'switch',
        labelKey: 'loginConfig.fields.enablePasskey',
        path: 'methods.enabled.passkey',
      },
      {
        arrayOptions: methodOrderOptions(),
        hintKey: 'loginConfig.hints.methodOrder',
        kind: 'array-select',
        labelKey: 'loginConfig.fields.methodOrder',
        path: 'methods.order',
      },
    ],
    key: 'methods',
    labelKey: 'loginConfig.groups.methods',
  },
  {
    fields: [
      { kind: 'switch', labelKey: 'loginConfig.fields.thirdPartyVisible', path: 'thirdParty.visible' },
      {
        kind: 'select',
        labelKey: 'loginConfig.fields.thirdPartyMode',
        options: [
          { labelKey: 'loginConfig.options.iconText', value: 'both' },
          { labelKey: 'loginConfig.options.iconOnly', value: 'icon' },
          { labelKey: 'loginConfig.options.textOnly', value: 'text' },
        ],
        path: 'thirdParty.mode',
      },
      {
        kind: 'select',
        labelKey: 'loginConfig.fields.thirdPartySize',
        options: sizeOptions,
        path: 'thirdParty.size',
      },
      {
        kind: 'number',
        labelKey: 'loginConfig.fields.thirdPartyGap',
        max: 80,
        min: 0,
        path: 'thirdParty.gap',
        unit: 'px',
      },
      {
        kind: 'switch',
        labelKey: 'loginConfig.fields.thirdPartyDivider',
        path: 'thirdParty.divider',
      },
      {
        kind: 'textarea',
        labelKey: 'loginConfig.fields.thirdPartyStyle',
        path: 'thirdParty.style',
      },
    ],
    key: 'thirdParty',
    labelKey: 'loginConfig.groups.thirdParty',
  },
  {
    fields: [
      {
        kind: 'switch',
        labelKey: 'loginConfig.fields.registerLinkVisible',
        path: 'links.registerVisible',
      },
      {
        kind: 'switch',
        labelKey: 'loginConfig.fields.forgetLinkVisible',
        path: 'links.forgetVisible',
      },
      {
        kind: 'select',
        labelKey: 'loginConfig.fields.linkAlign',
        options: [
          { labelKey: 'loginConfig.options.spaceBetween', value: 'between' },
          { labelKey: 'loginConfig.options.center', value: 'center' },
          { labelKey: 'loginConfig.options.start', value: 'start' },
          { labelKey: 'loginConfig.options.end', value: 'end' },
        ],
        path: 'links.align',
      },
    ],
    key: 'links',
    labelKey: 'loginConfig.groups.links',
  },
  {
    fields: [
      { kind: 'switch', labelKey: 'loginConfig.fields.footerVisible', path: 'footer.visible' },
      {
        kind: 'select',
        labelKey: 'loginConfig.fields.footerAlign',
        options: [
          { labelKey: 'loginConfig.options.center', value: 'center' },
          { labelKey: 'loginConfig.options.start', value: 'start' },
          { labelKey: 'loginConfig.options.end', value: 'end' },
        ],
        path: 'footer.align',
      },
      {
        kind: 'switch',
        labelKey: 'loginConfig.fields.themeSwitchVisible',
        path: 'widgets.themeSwitch',
      },
      {
        kind: 'switch',
        labelKey: 'loginConfig.fields.localeSwitchVisible',
        path: 'widgets.localeSwitch',
      },
      {
        kind: 'select',
        labelKey: 'loginConfig.fields.widgetPosition',
        options: [
          { labelKey: 'loginConfig.options.topRight', value: 'top-right' },
          { labelKey: 'loginConfig.options.topLeft', value: 'top-left' },
          { labelKey: 'loginConfig.options.bottomRight', value: 'bottom-right' },
          { labelKey: 'loginConfig.options.bottomLeft', value: 'bottom-left' },
        ],
        path: 'widgets.position',
      },
    ],
    key: 'extras',
    labelKey: 'loginConfig.groups.extras',
  },
  {
    fields: [
      {
        hintKey: 'loginConfig.hints.customCss',
        kind: 'textarea',
        labelKey: 'loginConfig.fields.customCss',
        path: 'customCss',
      },
      {
        hintKey: 'loginConfig.hints.legacyBackgroundStyle',
        kind: 'textarea',
        labelKey: 'loginConfig.fields.legacyBackgroundStyle',
        path: 'legacy.backgroundStyle',
      },
      {
        hintKey: 'loginConfig.hints.legacyPanelStyle',
        kind: 'textarea',
        labelKey: 'loginConfig.fields.legacyPanelStyle',
        path: 'legacy.panelStyle',
      },
    ],
    key: 'advanced',
    labelKey: 'loginConfig.groups.advanced',
  },
];
