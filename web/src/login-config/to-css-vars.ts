import type { LoginConfig } from './types';

import type { ShadowSize } from './types';

const SHADOWS: Record<ShadowSize, string> = {
  lg: '0 18px 48px rgb(0 0 0 / 18%)',
  md: '0 8px 28px rgb(0 0 0 / 12%)',
  none: 'none',
  sm: '0 2px 8px rgb(0 0 0 / 8%)',
};

/**
 * 配置 → CSS 自定义属性。
 *
 * 渲染层只消费 `--login-*` 变量，因此新增一个可配置样式项 = 在 defaults/schema
 * 里加字段 + 在这里映射成变量 + 在 SCSS 里引用变量，不需要在组件里散落内联样式。
 */
export function loginConfigToCssVars(config: LoginConfig): Record<string, string> {
  const { background, brand, form, layout, theme, thirdParty } = config;

  const vars: Record<string, string> = {
    '--login-aside-width': layout.asideWidth > 0 ? `${layout.asideWidth}px` : 'auto',
    '--login-bg-blur': `${background.blur}px`,
    '--login-bg-color': background.color || 'var(--app-bg)',
    '--login-bg-fit': background.imageFit,
    '--login-bg-gradient': background.gradient || 'none',
    '--login-bg-image': background.imageUrl ? `url("${background.imageUrl}")` : 'none',
    '--login-bg-overlay': background.overlay || 'transparent',
    '--login-bg-position': background.imagePosition || 'center',
    '--login-button-radius': `${form.buttonRadius}px`,
    '--login-gap': `${layout.gap}px`,
    '--login-input-height': form.inputHeight > 0 ? `${form.inputHeight}px` : 'auto',
    '--login-input-radius': `${form.inputRadius}px`,
    '--login-logo-height': `${brand.logoHeight}px`,
    '--login-panel-gutter': `${layout.panelGutter}px`,
    '--login-aside-gutter': `${layout.asideGutter}px`,
    '--login-panel-logo-height': `${brand.panelLogoHeight}px`,
    '--login-panel-max-width': `${layout.panelMaxWidth}px`,
    '--login-panel-padding': `${layout.panelPadding}px`,
    '--login-panel-radius': `${layout.panelRadius}px`,
    '--login-panel-shadow': SHADOWS[layout.panelShadow],
    '--login-panel-width': `${layout.panelWidth}px`,
    '--login-primary': theme.primaryColor,
    '--login-radius': `${Math.round(theme.radius * 16)}px`,
    '--login-third-gap': `${thirdParty.gap}px`,
  };

  if (theme.fontFamily) {
    vars['--login-font-family'] = theme.fontFamily;
  }

  return vars;
}
