<script lang="ts" setup>
import type { LoginConfig } from '@/login-config';

import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';

import { darkTheme, lightTheme, NConfigProvider } from 'naive-ui';

import { loginConfigToCssVars, legacyStyleObject } from '@/login-config';
import AppLocaleSwitch from '@/layouts/components/AppLocaleSwitch.vue';
import AppThemeSwitch from '@/layouts/components/AppThemeSwitch.vue';
import { t } from '@/locales';
import { usePreferencesStore } from '@/stores/preferences';
import { darken, lighten, themeColor } from '@/utils/color';

/**
 * 登录页外壳（纯渲染，不含任何取数逻辑）：
 * 布局分栏、背景、品牌区、面板、页脚、挂件全部由 `LoginConfig` 驱动，
 * 尺寸与颜色通过 CSS 变量（--login-*）下发给子内容。
 *
 * 配置器里的实时预览也复用本组件（variant=embed）。
 */
const props = withDefaults(
  defineProps<{
    config: LoginConfig;
    /** 嵌入预览使用待编辑应用的名称，不读取管理员当前登录的应用名。 */
    previewAppName?: string;
    /** page=整页（min-height:100vh）；embed=嵌入容器（占满父级） */
    variant?: 'embed' | 'page';
  }>(),
  { variant: 'page' },
);

const preferences = usePreferencesStore();
const appName = computed(() => props.variant === 'embed' ? props.previewAppName ?? '' : preferences.appName);

/**
 * 断点按「自身容器宽度」判定，而不是窗口宽度：
 * 嵌在配置器预览里时容器只有几百 px，用窗口宽度会把品牌区压成一条竖排文字。
 * 整页（variant=page）时容器宽度就等于视口宽度，行为与媒体查询一致。
 */
const shellRef = ref<HTMLElement | null>(null);
const containerWidth = ref(0);
let resizeObserver: ResizeObserver | null = null;

onMounted(() => {
  if (!shellRef.value) return;
  containerWidth.value = shellRef.value.clientWidth;
  resizeObserver = new ResizeObserver((entries) => {
    const width = entries[0]?.contentRect.width ?? 0;
    if (width > 0) containerWidth.value = width;
  });
  resizeObserver.observe(shellRef.value);
});

onBeforeUnmount(() => resizeObserver?.disconnect());

const isNarrow = computed(() => {
  // 首帧还没测到宽度时先按宽屏渲染，避免闪烁
  if (!containerWidth.value) return false;
  return containerWidth.value < Math.max(320, props.config.layout.breakpoint);
});

const showAside = computed(
  () =>
    props.config.layout.mode !== 'center'
    && props.config.layout.asideVisible
    && !isNarrow.value,
);

const showAsideLogo = computed(
  () =>
    props.config.brand.logoVisible
    && props.config.brand.panelLogoRule !== 'top-only',
);
const showPanelLogo = computed(
  () => props.config.brand.panelLogoVisible && props.config.brand.panelLogoRule !== 'side-only',
);

/** logo 自身是否已含文字（宽版字标）→ 不再重复渲染应用名 */
const logoIsWordmark = ref(false);

function handleLogoLoaded(event: Event): void {
  const image = event.target as HTMLImageElement;
  if (!image?.naturalWidth || !image?.naturalHeight) return;
  logoIsWordmark.value = image.naturalWidth / image.naturalHeight > 2.2;
}

/** 是否还需要单独渲染应用名（logo 自带字标时不需要，避免「HuiPass / AuthCenter」并排重复） */
const showAppName = computed(() => {
  const hasLogo = showAside.value ? showAsideLogo.value : showPanelLogo.value;
  return props.config.brand.nameVisible && !!appName.value && !(hasLogo && logoIsWordmark.value);
});

const logoSrc = computed(() =>
  preferences.isDark
    ? props.config.brand.logoDark || props.config.brand.logoLight
    : props.config.brand.logoLight || props.config.brand.logoDark,
);

watch(logoSrc, () => { logoIsWordmark.value = false; });

// 编辑时允许输入暂时不完整；留空时和应用主题保持一致。
const primaryColor = computed(() => themeColor(props.config.theme.primaryColor) ?? preferences.state.theme.colorPrimary);

/** 布局变量 + 旧版背景样式串（后者可直接覆盖 background-* 等属性） */
const shellStyle = computed<Record<string, string>>(() => ({
  ...loginConfigToCssVars(props.config),
  '--login-primary': primaryColor.value,
  ...legacyStyleObject(props.config.legacy.backgroundStyle),
}));

const panelStyle = computed<Record<string, string>>(() =>
  legacyStyleObject(props.config.legacy.panelStyle),
);

/** 登录页自己的主题（与登录后的后台主题相互独立） */
const themeOverrides = computed(() => {
  const primary = primaryColor.value;
  const radius = Math.round(props.config.theme.radius * 16);
  return {
    common: {
      borderRadius: `${radius}px`,
      primaryColor: primary,
      primaryColorHover: lighten(primary, 7),
      primaryColorPressed: darken(primary, 7),
      primaryColorSuppl: lighten(primary, 7),
    },
  };
});

const naiveTheme = computed(() => (preferences.isDark ? darkTheme : lightTheme));

const year = new Date().getFullYear();
const footerAlignClass = computed(() => `is-${props.config.footer.align}`);
const widgetsClass = computed(() => `auth-shell__widgets--${props.config.widgets.position}`);
</script>

<template>
  <div
    ref="shellRef"
    class="auth-shell"
    :class="[
      `auth-shell--${config.layout.mode}`,
      `auth-shell--${variant}`,
      `auth-shell--bg-${config.background.type}`,
      {
        'auth-shell--aside-fixed': config.layout.asideWidth > 0,
        'auth-shell--aside-hidden': !showAside,
      },
    ]"
    :style="shellStyle"
  >
    <div
      v-if="config.background.type === 'image' && config.background.imageUrl"
      class="auth-shell__bg"
      aria-hidden="true"
    />
    <div v-if="config.background.overlay" class="auth-shell__overlay" aria-hidden="true" />

    <NConfigProvider
      class="auth-shell__provider"
      :theme="naiveTheme"
      :theme-overrides="themeOverrides"
    >
      <div class="auth-shell__body">
        <div
          v-if="config.widgets.themeSwitch || config.widgets.localeSwitch"
          class="auth-shell__widgets"
          :class="widgetsClass"
        >
          <AppThemeSwitch v-if="config.widgets.themeSwitch" />
          <AppLocaleSwitch v-if="config.widgets.localeSwitch" />
        </div>

        <aside v-if="showAside" class="auth-shell__aside">
          <img
            v-if="showAsideLogo && logoSrc"
            class="auth-shell__aside-logo"
            :src="logoSrc"
            alt="logo"
            @load="handleLogoLoaded"
          />
          <h1 v-if="showAppName" class="auth-shell__title">
            {{ appName }}
          </h1>
          <p v-if="config.brand.subtitleVisible" class="auth-shell__subtitle">
            {{ t('app.subtitle') }}
          </p>
        </aside>

        <!-- 品牌展示区与登录面板之间的可选分隔 -->
        <div
          v-if="showAside && config.layout.divider !== 'none'"
          class="auth-shell__divider"
          :class="`auth-shell__divider--${config.layout.divider}`"
          aria-hidden="true"
        />

        <div class="auth-shell__panel-wrap">
          <div class="auth-shell__panel" :style="panelStyle">
            <div
              v-if="showPanelLogo && logoSrc"
              class="auth-shell__panel-logo"
            >
              <img :src="logoSrc" alt="logo" @load="handleLogoLoaded" />
            </div>

            <div
              v-if="!showAside && (showAppName || config.brand.subtitleVisible)"
              class="auth-shell__panel-head"
            >
              <h1 v-if="showAppName" class="auth-shell__panel-title">
                {{ appName }}
              </h1>
              <p v-if="config.brand.subtitleVisible" class="auth-shell__panel-subtitle">
                {{ t('app.subtitle') }}
              </p>
            </div>

            <slot />
          </div>
        </div>
      </div>

      <footer
        v-if="config.footer.visible"
        class="auth-shell__footer"
        :class="footerAlignClass"
      >
        © {{ year }} {{ appName }}
      </footer>
    </NConfigProvider>

    <!-- 嵌入预览与后台共享文档，不能把应用自定义样式注入管理页。 -->
    <component :is="'style'" v-if="variant === 'page' && config.customCss">{{ config.customCss }}</component>
  </div>
</template>

<style lang="scss" scoped>
.auth-shell {
  position: relative;
  display: flex;
  overflow: hidden;
  width: 100%;
  min-height: 100vh;
  flex-direction: column;
  background-color: var(--login-bg-color);
  font-family: var(--login-font-family, inherit);

  &--embed {
    height: 100%;
    min-height: 100%;
  }

  &--bg-gradient {
    background-image: var(--login-bg-gradient);
    background-size: cover;
  }
}

.auth-shell__bg {
  position: absolute;
  inset: calc(-1 * var(--login-bg-blur) * 2);
  background-image: var(--login-bg-image);
  background-position: var(--login-bg-position);
  background-repeat: no-repeat;
  background-size: var(--login-bg-fit);
  filter: blur(var(--login-bg-blur));
}

.auth-shell__overlay {
  position: absolute;
  z-index: 0;
  inset: 0;
  background: var(--login-bg-overlay);
}

.auth-shell__provider {
  position: relative;
  z-index: 1;
  display: flex;
  height: 100%;
  flex: 1;
  flex-direction: column;
  min-height: 0;
}

.auth-shell__body {
  position: relative;
  display: flex;
  flex: 1;
  gap: var(--login-gap);
  min-height: 0;
}

/* left 模式：面板在左、品牌区在右（镜像布局） */
.auth-shell--left .auth-shell__body {
  flex-direction: row-reverse;
}

.auth-shell--left .auth-shell__aside {
  align-items: flex-end;
  text-align: right;
}

.auth-shell--left .auth-shell__aside-logo {
  object-position: right center;
}

/* 品牌区与面板之间的可选分隔（none 时不渲染） */
.auth-shell__divider {
  width: 1px;
  height: 58%;
  flex-shrink: 0;
  align-self: center;
  border-radius: 999px;
  background-color: var(--app-border-strong);

  &--gradient {
    background: linear-gradient(
      to bottom,
      transparent,
      var(--app-border-strong) 18%,
      var(--app-border-strong) 82%,
      transparent
    );
  }

  &--glow {
    width: 56px;
    height: 72%;
    background: linear-gradient(
      90deg,
      transparent,
      color-mix(in srgb, var(--login-primary) 10%, transparent) 50%,
      transparent
    );
  }
}

.auth-shell__widgets {
  position: absolute;
  z-index: 2;
  display: flex;
  gap: 4px;

  &--top-right {
    top: 12px;
    right: 16px;
  }

  &--top-left {
    top: 12px;
    left: 16px;
  }

  &--bottom-right {
    right: 16px;
    bottom: 12px;
  }

  &--bottom-left {
    bottom: 12px;
    left: 16px;
  }
}

.auth-shell__aside {
  display: flex;
  overflow: hidden;
  flex: 1;
  flex-direction: column;
  justify-content: center;
  gap: 12px;
  padding: 48px 6vw;
}

/* 自动双栏作为一组居中，宽屏的多余空间留在两侧，而不是留在 Logo 和表单之间。 */
.auth-shell:not(.auth-shell--aside-fixed, .auth-shell--aside-hidden) {
  .auth-shell__body {
    justify-content: center;
  }

  .auth-shell__aside {
    flex: 0 1 clamp(320px, 27%, 392px);
    min-width: 0;
    padding-inline: 24px;
  }
}

.auth-shell--aside-fixed .auth-shell__aside {
  width: var(--login-aside-width);
  flex: 0 0 auto;
}

.auth-shell__aside-logo {
  width: auto;
  max-width: 220px;
  height: var(--login-logo-height);
  object-fit: contain;
  object-position: left center;
}

.auth-shell__title {
  margin: 0;
  color: var(--app-text);
  font-size: 30px;
  font-weight: 700;
  letter-spacing: 0.02em;
}

.auth-shell__subtitle {
  margin: 0;
  color: var(--app-text-muted);
  font-size: 14px;
}

.auth-shell__panel-wrap {
  display: flex;
  width: var(--login-panel-width);
  flex-shrink: 0;
  align-items: center;
  justify-content: center;
  padding: 32px;
}

/* 左右分栏：面板列向外侧留出可配置的 gutter，避免卡片贴着屏幕边缘 */
.auth-shell--right .auth-shell__panel-wrap {
  width: calc(var(--login-panel-width) + var(--login-panel-gutter, 0px));
  padding-right: calc(32px + var(--login-panel-gutter, 0px));
}

.auth-shell--left .auth-shell__panel-wrap {
  width: calc(var(--login-panel-width) + var(--login-panel-gutter, 0px));
  padding-left: calc(32px + var(--login-panel-gutter, 0px));
}

/* 品牌区隐藏（居中模式 / 窄屏 / 关闭品牌区）时面板占满宽度并居中 */
.auth-shell--center .auth-shell__panel-wrap,
.auth-shell--aside-hidden .auth-shell__panel-wrap {
  width: 100%;
  padding: 32px;
}

.auth-shell__panel {
  width: 100%;
  max-width: var(--login-panel-max-width);
  padding: var(--login-panel-padding);
  border: 1px solid var(--app-border);
  border-radius: var(--login-panel-radius);
  background-color: var(--app-card-bg);
  box-shadow: var(--login-panel-shadow);
}

.auth-shell__panel-logo {
  display: flex;
  justify-content: center;
  margin-bottom: 16px;

  img {
    height: var(--login-panel-logo-height);
    max-width: 100%;
    object-fit: contain;
  }
}

/* 品牌区隐藏（居中模式或窄屏）时，品牌信息回到面板内 */
.auth-shell__panel-head {
  margin-bottom: 16px;
  text-align: center;
}

.auth-shell__panel-title {
  margin: 0;
  color: var(--app-text);
  font-size: 20px;
  font-weight: 600;
}

.auth-shell__panel-subtitle {
  margin: 6px 0 0;
  color: var(--app-text-muted);
  font-size: 12px;
}

.auth-shell__footer {
  position: relative;
  z-index: 1;
  padding: 12px 16px;
  color: var(--app-text-muted);
  font-size: 12px;

  &.is-center {
    text-align: center;
  }

  &.is-start {
    text-align: left;
  }

  &.is-end {
    text-align: right;
  }
}

@media (width <= 900px) {
  .auth-shell--aside-hidden .auth-shell__panel-wrap,
  .auth-shell--center .auth-shell__panel-wrap {
    width: 100%;
    padding: 24px 16px;
  }
}
</style>
