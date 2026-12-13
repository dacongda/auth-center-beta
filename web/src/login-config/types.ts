/**
 * 登录页配置契约（v1）。
 *
 * 设计目标：登录页的一切「外观与结构」都可被一份 JSON 描述，后端以后只需
 * 存储/下发这份 JSON 即可改造登录页，前端不需要再改代码。
 * 文案仍由 i18n 词典提供（见约定：配置只管样式与结构，不含文案）。
 */

export const LOGIN_CONFIG_VERSION = 1;

/** 登录面板位置：左右分栏或居中 */
export type PanelSide = 'center' | 'left' | 'right';
/** 品牌展示区与登录面板之间的分隔样式 */
export type PanelDivider = 'glow' | 'gradient' | 'line' | 'none';
export type BackgroundType = 'color' | 'gradient' | 'image';
export type ImageFit = 'auto' | 'contain' | 'cover';
export type ShadowSize = 'lg' | 'md' | 'none' | 'sm';
export type TabsStyle = 'bar' | 'line' | 'segment';
export type LabelPlacement = 'left' | 'top';
export type ControlSize = 'large' | 'medium' | 'small';
export type ButtonType = 'default' | 'primary' | 'tertiary';
export type ThirdPartyMode = 'both' | 'icon' | 'text';
export type WidgetPosition = 'bottom-left' | 'bottom-right' | 'top-left' | 'top-right';
export type LoginMethodKey = 'code' | 'passkey' | 'password';

/** 布局：面板尺寸、圆角、阴影、分栏比例、响应式断点 */
export interface LoginLayoutConfig {
  mode: PanelSide;
  /** 面板容器的目标宽度（px） */
  panelWidth: number;
  /** 面板卡片最大宽度（px） */
  panelMaxWidth: number;
  panelRadius: number;
  panelPadding: number;
  panelShadow: ShadowSize;
  /** 面板列到视口外侧边缘的留白（px）；0 表示贴边 */
  panelGutter: number;
  asideGutter: number;
  /** 品牌展示区与登录面板之间的分隔样式 */
  divider: PanelDivider;
  /** 宽屏是否显示左侧品牌区 */
  asideVisible: boolean;
  /** 品牌区宽度，0 表示自适应剩余空间 */
  asideWidth: number;
  gap: number;
  /** 小于该宽度时自动隐藏品牌区、面板居中 */
  breakpoint: number;
}

/** 背景：纯色 / 渐变 / 图片（含模糊与遮罩） */
export interface LoginBackgroundConfig {
  type: BackgroundType;
  /** 空字符串表示沿用主题背景色 */
  color: string;
  gradient: string;
  imageUrl: string;
  imageFit: ImageFit;
  imagePosition: string;
  /** 背景图模糊半径（px） */
  blur: number;
  /** 遮罩色，如 rgba(0,0,0,.35)；空字符串表示不加遮罩 */
  overlay: string;
}

/** 品牌：Logo 显隐/尺寸/明暗两套、应用名与副标题显隐 */
export interface LoginBrandConfig {
  nameVisible: boolean;
  logoVisible: boolean;
  logoLight: string;
  logoDark: string;
  logoHeight: number;
  panelLogoVisible: boolean;
  /** all=两处都显示；side-only=仅品牌区；top-only=仅表单上方 */
  panelLogoRule: 'all' | 'side-only' | 'top-only';
  panelLogoHeight: number;
  subtitleVisible: boolean;
}

/** 主题：主色、圆角（rem）、字体族（空=系统默认） */
export interface LoginThemeConfig {
  primaryColor: string;
  radius: number;
  fontFamily: string;
}

/** 表单外观：页签、标签、输入框与按钮的尺寸/圆角/宽度 */
export interface LoginFormConfig {
  tabsVisible: boolean;
  tabsStyle: TabsStyle;
  /** 只有一种登录方式时是否也显示页签 */
  showTabsIfSingle: boolean;
  labelPlacement: LabelPlacement;
  showLabels: boolean;
  inputSize: ControlSize;
  inputRadius: number;
  /** 0 表示高度跟随 size */
  inputHeight: number;
  buttonSize: ControlSize;
  buttonType: ButtonType;
  buttonRadius: number;
  buttonBlock: boolean;
  /** 兼容旧数据：原样透传的 CSS 字符串 */
  inputStyle: string;
  buttonStyle: string;
}

/** 登录方式：可用集合与顺序（实际可用性还要看应用配置的 loginMethods） */
export interface LoginMethodsConfig {
  order: LoginMethodKey[];
  enabled: Record<LoginMethodKey, boolean>;
}

/** 第三方登录按钮：显隐、图标/文字、尺寸、间距、分隔线 */
export interface LoginThirdPartyConfig {
  visible: boolean;
  mode: ThirdPartyMode;
  size: ControlSize;
  gap: number;
  divider: boolean;
  /** 兼容旧数据：原样透传的 CSS 字符串 */
  style: string;
}

/** 表单下方的辅助链接 */
export interface LoginLinksConfig {
  registerVisible: boolean;
  forgetVisible: boolean;
  align: 'between' | 'center' | 'end' | 'start';
}

/** 页脚：仅版权行（文案由 i18n 与当前品牌名合成） */
export interface LoginFooterConfig {
  visible: boolean;
  align: 'center' | 'end' | 'start';
}

/** 右上/右下角挂件 */
export interface LoginWidgetsConfig {
  themeSwitch: boolean;
  localeSwitch: boolean;
  position: WidgetPosition;
}

/** 旧版后端下发的原始 CSS 字符串，保留以兼容既有数据 */
export interface LoginLegacyConfig {
  backgroundStyle: string;
  panelStyle: string;
}

export interface LoginConfig {
  version: number;
  layout: LoginLayoutConfig;
  background: LoginBackgroundConfig;
  brand: LoginBrandConfig;
  theme: LoginThemeConfig;
  form: LoginFormConfig;
  methods: LoginMethodsConfig;
  thirdParty: LoginThirdPartyConfig;
  links: LoginLinksConfig;
  footer: LoginFooterConfig;
  widgets: LoginWidgetsConfig;
  /** 逃生口：追加的自定义 CSS，仅管理员可改 */
  customCss: string;
  legacy: LoginLegacyConfig;
}

/** 任意层级的局部覆盖（数组按整体替换） */
export type DeepPartial<T> = T extends (infer U)[]
  ? U[]
  : T extends object
    ? { [K in keyof T]?: DeepPartial<T[K]> }
    : T;

export type LoginConfigPatch = DeepPartial<LoginConfig>;

/** 配置分组键，用于分组校验与配置器分组 */
export const LOGIN_CONFIG_GROUPS = [
  'layout',
  'background',
  'brand',
  'theme',
  'form',
  'methods',
  'thirdParty',
  'links',
  'footer',
  'widgets',
  'legacy',
] as const;

export type LoginConfigGroup = (typeof LOGIN_CONFIG_GROUPS)[number];

export const LOGIN_METHOD_KEYS: LoginMethodKey[] = ['password', 'code', 'passkey'];
