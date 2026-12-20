<script lang="ts" setup>
import type { User, UserSession } from '@/types/models';

import { computed, onMounted, ref } from 'vue';
import { useRouter } from 'vue-router';

import { NAvatar, NButton, NSpin, NTag } from 'naive-ui';
import dayjs from 'dayjs';

import {
  getGroupTreeApi,
  getMyInfoApi,
  getMySessionListApi,
  getUserCredentialsApi,
} from '@/api';
import AppIcon from '@/components/AppIcon.vue';
import AppPage from '@/components/AppPage.vue';
import { useMenu } from '@/composables/use-menu';
import { t } from '@/locales';
import { usePreferencesStore } from '@/stores/preferences';
import { useUserStore } from '@/stores/user';
import { businessRoles, getFlatGroupTree } from '@/utils/group';

/**
 * 工作台：登录后的落地页。
 * 聚合「身份概览 + 安全状态 + 最近登录 + 快捷入口」，数据都取当前用户可见的接口，
 * 任一接口失败只影响对应区块（不整页报错）。
 */
const router = useRouter();
const userStore = useUserStore();
const { menus } = useMenu();
const preferences = usePreferencesStore();

const loading = ref(true);
const profile = ref<null | User>(null);
const sessions = ref<UserSession[]>([]);
const passkeyCount = ref<null | number>(null);
const groupName = ref('');

const greeting = computed(() => {
  const hour = new Date().getHours();
  if (hour < 6) return t('dashboard.greeting.lateNight');
  if (hour < 9) return t('dashboard.greeting.morning');
  if (hour < 12) return t('dashboard.greeting.forenoon');
  if (hour < 14) return t('dashboard.greeting.noon');
  if (hour < 18) return t('dashboard.greeting.afternoon');
  return t('dashboard.greeting.evening');
});

const heroTitle = computed(() =>
  t('dashboard.hero.title', {
    greeting: greeting.value,
    name: userStore.displayName || t('dashboard.hero.defaultName'),
  }),
);

const roleLabel = computed(() => {
  if (userStore.isPlatformAdmin) return t('dashboard.role.platformAdmin');
  return userStore.isAdmin ? t('dashboard.role.admin') : t('dashboard.role.user');
});

const applicationName = computed(
  () => userStore.userInfo?.loginApplication?.displayName || t('dashboard.currentApplication'),
);

const primaryColor = computed(() => preferences.state.theme.colorPrimary);

const primarySoft = computed(
  () =>
    `linear-gradient(120deg, color-mix(in srgb, ${primaryColor.value} 16%, transparent), transparent 62%)`,
);

/** 统计卡图标：主色描边 + 淡主色底 */
const statIconStyle = computed(() => ({
  background: `color-mix(in srgb, ${primaryColor.value} 12%, transparent)`,
  color: primaryColor.value,
}));

const mfaCount = computed(
  () =>
    [
      profile.value?.enableEmailMfa,
      profile.value?.enablePhoneMfa,
      profile.value?.enableTotpMfa,
    ].filter(Boolean).length,
);

function statusText(value?: null | string, verified?: boolean): string {
  if (!value) return t('dashboard.stats.unbound');
  return verified ? t('dashboard.stats.verified') : t('dashboard.stats.unverified');
}

const stats = computed(() => [
  {
    hint: mfaCount.value > 0
      ? t('dashboard.stats.mfaHintEnabled')
      : t('dashboard.stats.mfaHintSuggested'),
    icon: 'shield',
    label: t('dashboard.stats.mfa'),
    value: mfaCount.value > 0
      ? t('dashboard.stats.mfaEnabled', { count: mfaCount.value })
      : t('dashboard.stats.mfaDisabled'),
  },
  {
    hint: t('dashboard.stats.passkeyHint'),
    icon: 'key',
    label: t('dashboard.stats.passkey'),
    value: passkeyCount.value === null
      ? '-'
      : t('dashboard.stats.passkeyCount', { count: passkeyCount.value }),
  },
  {
    hint: profile.value?.email || t('dashboard.stats.emailHint'),
    icon: 'mail',
    label: t('dashboard.stats.email'),
    value: statusText(profile.value?.email, profile.value?.emailVerified),
  },
  {
    hint: profile.value?.phone || t('dashboard.stats.phoneHint'),
    icon: 'phone',
    label: t('dashboard.stats.phone'),
    value: statusText(profile.value?.phone, profile.value?.phoneVerified),
  },
]);

const safeTips = computed(() => {
  const tips: { action?: string; text: string }[] = [];
  if (mfaCount.value === 0) {
    tips.push({ action: t('dashboard.tips.enableMfa'), text: t('dashboard.tips.noMfa') });
  }
  if (profile.value && !profile.value.email) {
    tips.push({ action: t('dashboard.tips.bindEmail'), text: t('dashboard.tips.emailUnbound') });
  } else if (profile.value?.email && !profile.value.emailVerified) {
    tips.push({
      action: t('dashboard.tips.verifyEmail'),
      text: t('dashboard.tips.emailUnverified'),
    });
  }
  if (profile.value && !profile.value.phone) {
    tips.push({ action: t('dashboard.tips.bindPhone'), text: t('dashboard.tips.phoneUnbound') });
  } else if (profile.value?.phone && !profile.value.phoneVerified) {
    tips.push({
      action: t('dashboard.tips.verifyPhone'),
      text: t('dashboard.tips.phoneUnverified'),
    });
  }
  if (passkeyCount.value === 0) {
    tips.push({ action: t('dashboard.tips.addPasskey'), text: t('dashboard.tips.noPasskey') });
  }
  if (profile.value?.isForbidden) tips.push({ text: t('dashboard.tips.accountDisabled') });
  return tips;
});

const recentSessions = computed(() => sessions.value.slice(0, 3));

const quickLinks = computed(() => {
  const links = [
    { icon: 'account', label: t('menu.accountEdit'), to: '/account/editAccount/BasicInfo' },
    {
      icon: 'shield',
      label: t('dashboard.shortcuts.passwordSecurity'),
      to: '/account/editAccount/SafeInfo',
    },
    { icon: 'monitor', label: t('menu.sessions'), to: '/account/editAccount/SessionManagement' },
    {
      icon: 'link',
      label: t('dashboard.shortcuts.thirdPartySignIn'),
      to: '/account/editAccount/ThirdPartInfo',
    },
  ];
  if (userStore.isAdmin) {
    links.push(
      { icon: 'users', label: t('menu.users'), to: '/management/user' },
      { icon: 'apps', label: t('menu.applications'), to: '/auth-safe/application' },
      { icon: 'audit', label: t('menu.auditing'), to: '/auditing-logging/logging' },
    );
  }
  if (userStore.isPlatformAdmin) {
    links.push({ icon: 'provider', label: t('menu.providers'), to: '/auth-safe/provider' });
  }
  for (const menu of menus.value) {
    if (menu.path === '/system/features' || menu.path === '/payment') {
      links.push({ icon: menu.icon!, label: menu.label, to: menu.path });
    }
  }
  return links;
});

const loginMethodLabels = computed<Record<string, string>>(() => ({
  Code: t('dashboard.loginMethod.code'),
  Passkey: t('dashboard.loginMethod.passkey'),
  Password: t('dashboard.loginMethod.password'),
  ThirdPart: t('dashboard.loginMethod.thirdParty'),
}));

function methodLabel(method?: string): string {
  return loginMethodLabels.value[method ?? ''] ?? method ?? '-';
}

/** 角色名列表按当前语言的分隔符拼接 */
const roleText = computed(() => businessRoles(profile.value?.roles).join(t('dashboard.listSeparator')) || '-');

function formatTime(value?: string): string {
  if (!value) return '-';
  const parsed = dayjs(value);
  return parsed.isValid() ? parsed.format('MM-DD HH:mm') : '-';
}

function go(path: string): void {
  void router.push(path);
}

onMounted(async () => {
  const [info, sessionList, credentials, groups] = await Promise.all([
    getMyInfoApi().catch(() => null),
    getMySessionListApi({ page: 1, pageSize: 3 }).catch(() => [] as UserSession[]),
    getUserCredentialsApi().catch(() => null),
    getGroupTreeApi().catch(() => null),
  ]);

  profile.value = info;
  sessions.value = sessionList ?? [];
  passkeyCount.value = credentials ? credentials.length : null;

  const groupId = info?.groupId;
  if (groupId != null && groups) {
    const matched = getFlatGroupTree(groups).find(
      (group) => Number(group.id) === Number(groupId),
    );
    groupName.value = matched?.displayName || matched?.name || '';
  }

  loading.value = false;
});
</script>

<template>
  <AppPage :title="t('page.workspace')">
    <NSpin :show="loading">
      <div class="wk">
        <section class="wk__hero" :style="{ backgroundImage: primarySoft }">
          <div class="wk__hero-main">
            <NAvatar round :size="56" :src="userStore.avatar" />
            <div class="wk__hero-text">
              <h2 class="wk__hero-title">{{ heroTitle }}</h2>
              <div class="wk__hero-meta">
                <NTag :bordered="false" size="small" :type="userStore.isAdmin ? 'success' : 'default'">
                  {{ roleLabel }}
                </NTag>
                <span>{{ applicationName }}</span>
                <template v-if="groupName">
                  <span class="wk__dot">·</span>
                  <span>{{ groupName }}</span>
                </template>
              </div>
            </div>
          </div>
          <div class="wk__hero-actions">
            <NButton @click="go('/account/editAccount/BasicInfo')">
              {{ t('menu.accountEdit') }}
            </NButton>
            <NButton type="primary" @click="go('/account/editAccount/SessionManagement')">
              {{ t('menu.sessions') }}
            </NButton>
          </div>
        </section>

        <section class="wk__stats">
          <div v-for="stat in stats" :key="stat.label" class="wk__stat">
            <span class="wk__stat-icon" :style="statIconStyle">
              <AppIcon :icon="stat.icon" :size="18" />
            </span>
            <div class="wk__stat-body">
              <div class="wk__stat-label">{{ stat.label }}</div>
              <div class="wk__stat-value">{{ stat.value }}</div>
              <div class="wk__stat-hint">{{ stat.hint }}</div>
            </div>
          </div>
        </section>

        <div class="wk__grid">
          <section class="app-card">
            <h3 class="app-section-title">{{ t('dashboard.sections.accountInfo') }}</h3>
            <dl class="wk__list">
              <dt>{{ t('dashboard.fields.username') }}</dt>
              <dd>{{ userStore.userInfo?.username || profile?.id || '-' }}</dd>
              <dt>{{ t('dashboard.fields.name') }}</dt>
              <dd>{{ profile?.name || userStore.displayName || '-' }}</dd>
              <dt>{{ t('dashboard.fields.userId') }}</dt>
              <dd>{{ userStore.userInfo?.userId || profile?.id || '-' }}</dd>
              <dt>{{ t('dashboard.fields.group') }}</dt>
              <dd>{{ groupName || (profile?.groupId ? `#${profile.groupId}` : '-') }}</dd>
              <dt>{{ t('dashboard.fields.role') }}</dt>
              <dd>{{ roleText }}</dd>
              <dt>{{ t('dashboard.fields.loginApplication') }}</dt>
              <dd>{{ applicationName }}</dd>
            </dl>
          </section>

          <section class="app-card">
            <h3 class="app-section-title">{{ t('dashboard.sections.securityTips') }}</h3>
            <ul v-if="safeTips.length > 0" class="wk__tips">
              <li v-for="tip in safeTips" :key="tip.text" class="wk__tip">
                <span class="wk__tip-dot" />
                <span class="wk__tip-text">{{ tip.text }}</span>
                <NButton
                  v-if="tip.action"
                  size="tiny"
                  text
                  type="primary"
                  @click="go('/account/editAccount/SafeInfo')"
                >
                  {{ tip.action }}
                </NButton>
              </li>
            </ul>
            <div v-else class="wk__safe-ok">
              <AppIcon icon="check" :size="16" />
              {{ t('dashboard.sections.securityOk') }}
            </div>
          </section>
        </div>

        <section class="app-card">
          <div class="wk__card-head">
            <h3 class="app-section-title wk__card-title">
              {{ t('dashboard.sections.recentSessions') }}
            </h3>
            <NButton
              size="tiny"
              text
              type="primary"
              @click="go('/account/editAccount/SessionManagement')"
            >
              {{ t('dashboard.sections.viewAllSessions') }}
            </NButton>
          </div>
          <div v-if="recentSessions.length > 0" class="wk__sessions">
            <div v-for="session in recentSessions" :key="session.sessionId" class="wk__session">
              <span class="wk__session-app">{{ session.loginApplication || applicationName }}</span>
              <span class="wk__session-tag">{{ methodLabel(session.loginMethod) }}</span>
              <span class="wk__session-ip">{{ session.loginIp || '-' }}</span>
              <span class="wk__session-time">
                {{ t('dashboard.sessions.expiresAt', { time: formatTime(session.expiredAt) }) }}
              </span>
            </div>
          </div>
          <div v-else class="app-hint">{{ t('dashboard.sessions.empty') }}</div>
        </section>

        <section class="app-card">
          <h3 class="app-section-title">{{ t('dashboard.sections.shortcuts') }}</h3>
          <div class="wk__links">
            <button
              v-for="link in quickLinks"
              :key="link.to"
              class="wk__link"
              type="button"
              @click="go(link.to)"
            >
              <span class="wk__link-icon"><AppIcon :icon="link.icon" :size="18" /></span>
              <span>{{ link.label }}</span>
            </button>
          </div>
        </section>
      </div>
    </NSpin>
  </AppPage>
</template>

<style lang="scss" scoped>
.wk {
  display: flex;
  flex-direction: column;
  gap: 16px;
  padding-bottom: 8px;
}

.wk__hero {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 22px 24px;
  border: 1px solid var(--app-border);
  border-radius: 12px;
  background-color: var(--app-card-bg);
}

.wk__hero-main {
  display: flex;
  align-items: center;
  gap: 16px;
  min-width: 0;
}

.wk__hero-text {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
}

.wk__hero-title {
  margin: 0;
  color: var(--app-text);
  font-size: 20px;
  font-weight: 600;
  line-height: 1.3;
}

.wk__hero-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  color: var(--app-text-muted);
  font-size: 13px;
}

.wk__dot {
  color: var(--app-border-strong);
}

.wk__hero-actions {
  display: flex;
  flex-shrink: 0;
  gap: 10px;
}

.wk__stats {
  display: grid;
  gap: 12px;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
}

.wk__stat {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  padding: 16px;
  border: 1px solid var(--app-border);
  border-radius: 10px;
  background-color: var(--app-card-bg);
  transition: border-color 0.15s ease;

  &:hover {
    border-color: var(--app-border-strong);
  }
}

.wk__stat-icon {
  display: inline-flex;
  flex-shrink: 0;
  align-items: center;
  justify-content: center;
  width: 34px;
  height: 34px;
  border-radius: 9px;
  background-color: var(--app-active-bg);
  color: var(--app-text-muted);
}

.wk__stat-body {
  display: flex;
  overflow: hidden;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
}

.wk__stat-label {
  color: var(--app-text-muted);
  font-size: 12px;
}

.wk__stat-value {
  color: var(--app-text);
  font-size: 16px;
  font-weight: 600;
}

.wk__stat-hint {
  overflow: hidden;
  color: var(--app-text-muted);
  font-size: 12px;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.wk__grid {
  display: grid;
  gap: 16px;
  grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
}

.wk__list {
  display: grid;
  margin: 0;
  gap: 10px 16px;
  grid-template-columns: 88px 1fr;

  dt {
    color: var(--app-text-muted);
    font-size: 12px;
    line-height: 20px;
  }

  dd {
    margin: 0;
    color: var(--app-text);
    font-size: 13px;
    line-height: 20px;
    word-break: break-all;
  }
}

.wk__tips {
  display: flex;
  flex-direction: column;
  margin: 0;
  padding: 0;
  gap: 10px;
  list-style: none;
}

.wk__tip {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
}

.wk__tip-dot {
  flex-shrink: 0;
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background-color: var(--app-danger);
}

.wk__tip-text {
  min-width: 0;
  flex: 1;
  color: var(--app-text);
}

.wk__safe-ok {
  display: flex;
  align-items: center;
  gap: 8px;
  color: var(--app-text-muted);
  font-size: 13px;
}

.wk__card-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}

.wk__card-title {
  margin-bottom: 12px;
}

.wk__sessions {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.wk__session {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
  padding: 10px 12px;
  border: 1px solid var(--app-border);
  border-radius: 8px;
  font-size: 13px;
}

.wk__session-app {
  min-width: 120px;
  color: var(--app-text);
  font-weight: 500;
}

.wk__session-tag {
  padding: 1px 8px;
  border-radius: 999px;
  background-color: var(--app-active-bg);
  color: var(--app-text-muted);
  font-size: 12px;
}

.wk__session-ip {
  color: var(--app-text-muted);
}

.wk__session-time {
  margin-left: auto;
  color: var(--app-text-muted);
  font-size: 12px;
}

.wk__links {
  display: grid;
  gap: 10px;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
}

.wk__link {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 12px 14px;
  border: 1px solid var(--app-border);
  border-radius: 8px;
  background-color: var(--app-card-bg);
  color: var(--app-text);
  cursor: pointer;
  font-size: 13px;
  text-align: left;
  transition: all 0.15s ease;

  &:hover {
    border-color: var(--app-border-strong);
    background-color: var(--app-hover-bg);
  }
}

.wk__link-icon {
  display: inline-flex;
  align-items: center;
  color: var(--app-text-muted);
}
</style>
