import type { LoginConfig } from './types';

/**
 * 默认值 = 当前登录页的既有观感。
 * 改这里等于改「所有未做任何配置的部署」的登录页外观。
 */
export const defaultLoginConfig: LoginConfig = {
  background: {
    blur: 0,
    color: '',
    gradient: 'linear-gradient(135deg, #eef4ff 0%, #f7f8fa 55%, #fdf2f8 100%)',
    imageFit: 'cover',
    imagePosition: 'center',
    imageUrl: '',
    overlay: '',
    type: 'color',
  },
  brand: {
    logoDark: '/AuthCenterWideDarkLogo.svg',
    logoHeight: 46,
    logoLight: '/AuthCenterLogo.svg',
    logoVisible: true,
    nameVisible: true,
    panelLogoHeight: 34,
    panelLogoRule: 'all',
    panelLogoVisible: true,
    subtitleVisible: true,
  },
  customCss: '',
  footer: {
    align: 'center',
    visible: false,
  },
  form: {
    buttonBlock: true,
    buttonRadius: 6,
    buttonSize: 'large',
    buttonStyle: '',
    buttonType: 'primary',
    inputHeight: 0,
    inputRadius: 6,
    inputSize: 'large',
    inputStyle: '',
    labelPlacement: 'top',
    showLabels: false,
    showTabsIfSingle: false,
    tabsStyle: 'line',
    tabsVisible: true,
  },
  layout: {
    asideGutter: 152,
    asideVisible: true,
    asideWidth: 0,
    breakpoint: 900,
    divider: 'gradient',
    gap: 0,
    mode: 'right',
    panelGutter: 112,
    panelMaxWidth: 400,
    panelPadding: 26,
    panelRadius: 12,
    panelShadow: 'md',
    panelWidth: 480,
  },
  legacy: {
    backgroundStyle: '',
    panelStyle: '',
  },
  links: {
    align: 'between',
    forgetVisible: true,
    registerVisible: true,
  },
  methods: {
    enabled: { code: true, passkey: true, password: true },
    order: ['password', 'code', 'passkey'],
  },
  theme: {
    fontFamily: '',
    primaryColor: 'hsl(212, 100%, 45%)',
    radius: 0.5,
  },
  thirdParty: {
    divider: true,
    gap: 8,
    mode: 'both',
    size: 'large',
    style: '',
    visible: true,
  },
  version: 1,
  widgets: {
    localeSwitch: true,
    position: 'top-right',
    themeSwitch: true,
  },
};
