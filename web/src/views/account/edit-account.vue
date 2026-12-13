<script lang="ts" setup>
import type { MenuOption } from 'naive-ui';
import type { ApplicationDetail, Group, User } from '@/types/models';

import { computed, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import { useWindowSize } from '@vueuse/core';
import { NButton, NMenu, NSpin } from 'naive-ui';

import { getGroupTreeApi, getMyInfoApi } from '@/api';
import AppPage from '@/components/AppPage.vue';
import { t } from '@/locales';
import { useAuthStore } from '@/stores/auth';
import { useUserStore } from '@/stores/user';
import { getFlatGroupTree, getRolesByParentChain } from '@/utils/group';

import EditBasicInfo from './account-board/edit-basic-info.vue';
import EditSafeInfo from './account-board/edit-safe-info.vue';
import EditThirdPartInfo from './account-board/edit-third-part-info.vue';
import SessionManagement from './account-board/session-management.vue';
import SshKeys from './account-board/ssh-keys.vue';

defineOptions({ name: 'EditAccount' });

/**
 * 账户中心容器。
 *
 * 布局刻意沿用旧版（ui/apps/web-naive 的 account/edit-account.vue）的形态，
 * 而不是新版最初那种顶部页签：
 * - 一块固定高度（80vh）的圆角面板：左侧 240px 竖向菜单，右侧为子页内容；
 * - 视口宽度 <= 1024px 时收起侧栏，把同一份菜单改成顶部横向菜单；
 * - 菜单顺序 / 用词与旧版一致：
 *   BasicInfo → SafeInfo → ThirdPartInfo → SessionManagement。
 *
 * 与旧版的唯一结构差异：这里用普通的 flex 容器而不是 NLayout + NLayoutSider。
 * 原因是 NLayoutContent 在「无 sider」的纵向布局下拿不到确定高度，内容会撑破
 * 80vh 面板被裁掉；手写 flex 能保证桌面 / 窄屏两种形态都只有内容区滚动。
 *
 * 群组信息按需独立加载，不影响个人资料、安全设置或会话管理。
 */
const TAB_NAMES = ['BasicInfo', 'SafeInfo', 'ThirdPartInfo', 'SessionManagement', 'SshKeys'] as const;
type TabName = (typeof TAB_NAMES)[number];

/** 菜单项顺序与文案对齐旧版（含旧版「第三方登陆」的用词）；computed 保证切语言即时刷新 */
const MENU_OPTIONS = computed<MenuOption[]>(() => [
  { key: 'BasicInfo', label: t('account.edit.tabs.basicInfo') },
  { key: 'SafeInfo', label: t('account.edit.tabs.safeInfo') },
  { key: 'ThirdPartInfo', label: t('account.edit.tabs.thirdParty') },
  { key: 'SessionManagement', label: t('account.edit.tabs.sessions') },
  { key: 'SshKeys', label: t('account.edit.tabs.sshKeys') },
]);

const route = useRoute();
const router = useRouter();
const authStore = useAuthStore();
const userStore = useUserStore();

const { width: windowWidth } = useWindowSize();
/** 与旧版一致：> 1024px 显示左侧菜单，否则退化为顶部横向菜单 */
const displaySidebar = computed(() => windowWidth.value > 1024);

const myInfo = ref<null | User>(null);
const groups = ref<Group[]>([]);
const loading = ref(false);
let loadingGroups = false;

const activeTab = computed<TabName>(() => {
  const param = route.params.path;
  const value = Array.isArray(param) ? param[0] : param;
  return (TAB_NAMES as readonly string[]).includes(value ?? '')
    ? (value as TabName)
    : 'BasicInfo';
});

const currentGroup = computed(
  () => groups.value.find((item) => item.id === myInfo.value?.groupId) ?? null,
);
const groupName = computed(() => currentGroup.value?.name ?? '');
// 绑定回调也走登录接口，只接受顶级群组；资料页仍展示用户实际所属的群组。
const bindingGroupName = computed(() => {
  const group = currentGroup.value;
  if (!group) return '';
  const rootId = group.topId || group.id;
  return groups.value.find((item) => item.id === rootId && !item.parentId)?.name ?? '';
});
const inheritRoles = computed(() =>
  getRolesByParentChain(groups.value, currentGroup.value?.parentChain ?? ''),
);
const application = computed<null | ApplicationDetail>(
  () => userStore.userInfo?.loginApplication ?? null,
);

function handleTabChange(value: string | number) {
  void router.push({ name: 'EditAccount', params: { path: String(value) } });
}

/** 保存后同时刷新全局信息；任一路失败时，仍用另一路返回的最新头像和姓名。 */
async function loadProfile(refreshUser = false) {
  loading.value = true;
  try {
    const [info, account] = await Promise.all([
      getMyInfoApi().catch(() => null),
      refreshUser ? authStore.fetchUserInfo().catch(() => null) : null,
    ]);
    if (info) {
      myInfo.value = info;
      const current = userStore.userInfo;
      if (refreshUser && !account && current && current.userId === info.id) {
        userStore.setUserInfo({ ...current, avatar: info.avatar, realName: info.name });
      }
    } else if (account && myInfo.value && myInfo.value.id === account.userId) {
      myInfo.value.avatar = account.avatar;
      myInfo.value.name = account.realName;
    }
  } finally {
    loading.value = false;
  }
}

async function loadGroups() {
  if (loadingGroups || groups.value.length) return;
  loadingGroups = true;
  try {
    groups.value = getFlatGroupTree((await getGroupTreeApi()) ?? []);
  } catch {
    // 请求层已提示错误，下次进入依赖群组的子页时重试。
  } finally {
    loadingGroups = false;
  }
}

function loadTab() {
  const tab = activeTab.value;
  if (route.name !== 'EditAccount' || tab === 'SessionManagement' || tab === 'SshKeys') return;
  if (!myInfo.value && !loading.value) void loadProfile();
  if (tab === 'BasicInfo' || tab === 'ThirdPartInfo') void loadGroups();
}

watch(activeTab, loadTab, { immediate: true });
</script>

<template>
  <AppPage :title="t('account.edit.title')">
    <div class="account-panel">
      <aside v-if="displaySidebar" class="account-panel__sider">
        <NMenu :options="MENU_OPTIONS" :value="activeTab" @update:value="handleTabChange" />
      </aside>

      <div class="account-panel__main">
        <div v-if="!displaySidebar" class="account-panel__header">
          <NMenu
            mode="horizontal"
            :options="MENU_OPTIONS"
            :value="activeTab"
            @update:value="handleTabChange"
          />
        </div>

        <div class="account-panel__body">
          <SessionManagement v-if="activeTab === 'SessionManagement'" />
          <SshKeys v-else-if="activeTab === 'SshKeys'" />
          <NSpin v-else :show="loading" class="account-panel__spin">
            <div v-if="!myInfo" class="account-panel__placeholder">
              <NButton v-if="!loading" @click="loadTab">{{ t('common.refresh') }}</NButton>
            </div>

            <EditBasicInfo
              v-else-if="activeTab === 'BasicInfo'"
              :group-name="groupName"
              :inherit-roles="inheritRoles"
              :user-info="myInfo"
              @refresh="loadProfile(true)"
            />

            <EditSafeInfo
              v-else-if="activeTab === 'SafeInfo'"
              :application="application"
              :user-info="myInfo"
              @refresh="loadProfile(true)"
            />

            <EditThirdPartInfo
              v-else-if="activeTab === 'ThirdPartInfo'"
              :application="application"
              :group-name="bindingGroupName"
            />
          </NSpin>
        </div>
      </div>
    </div>
  </AppPage>
</template>

<style lang="scss" scoped>
.account-panel {
  display: flex;
  max-width: 1000px;
  height: 80vh;
  min-height: 460px;
  margin: 0 auto;
  overflow: hidden;
  border: 1px solid var(--app-border);
  border-radius: 8px;
  background-color: var(--app-card-bg);
  box-shadow: var(--app-shadow-sm);
}

.account-panel__sider {
  width: 240px;
  flex: 0 0 240px;
  overflow-y: auto;
  border-right: 1px solid var(--app-border);
}

.account-panel__main {
  display: flex;
  min-width: 0;
  flex: 1;
  flex-direction: column;
}

.account-panel__header {
  flex: 0 0 auto;
  border-bottom: 1px solid var(--app-border);
}

.account-panel__body {
  min-height: 0;
  flex: 1;
  overflow-y: auto;
}

/*
 * 这里刻意不再给 NSpin 设 height: 100%：子页根节点带 m-6 的上下外边距，
 * 一旦外层被撑成整卡高度，内容就会比卡片高出 24~48px，出现「内容没占满却
 * 有滚动条」的假滚动。让 spin 跟随内容自然高度后，只有内容真的超高才滚。
 */
.account-panel__spin {
  width: 100%;
}

.account-panel__placeholder {
  display: grid;
  height: 200px;
  place-items: center;
}
</style>
