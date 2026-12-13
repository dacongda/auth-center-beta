<script lang="ts" setup>
import type { ApplicationDetail, User } from '@/types/models';

import { computed, onMounted, reactive, ref } from 'vue';
import { useRouter } from 'vue-router';

import {
  NButton,
  NCard,
  NEmpty,
  NFlex,
  NH2,
  NInput,
  NList,
  NListItem,
  NModal,
  NPopconfirm,
  NSpace,
  NTag,
  useMessage,
} from 'naive-ui';

import {
  disableMfaApi,
  getUserCredentialsApi,
  removeCredentialApi,
  sendVerificationCodeApi,
  setPreferredMfaApi,
  updateCredentialNameApi,
  updateUserSafeInfoApi,
} from '@/api';
import SendCode from '@/components/SendCode.vue';
import VerifyUserPanel from '@/components/VerifyUserPanel.vue';
import { t } from '@/locales';
import { useAuthStore } from '@/stores/auth';

defineOptions({ name: 'EditSafeInfo' });

/**
 * 密码与安全：密码 / 邮箱 / 手机号修改（先 VerifyUserPanel 二次校验，
 * 再走验证码流程）、通行密钥管理、MFA（TOTP / 邮件 / 短信）开关与首选设置。
 *
 * 安全类修改会让后端吊销全部会话，成功后主动退出登录（logoutLocal，
 * 不再调 /auth/logout，避免拿到「注销失败」的误导性提示）。
 * 显示结构对齐旧版（web-naive）：NFlex + NThing + NList 的纵向信息流。
 */
const props = defineProps<{
  application: ApplicationDetail | null;
  userInfo: User;
}>();

const emit = defineEmits<{ refresh: [] }>();

type SafeItemType = 'Email' | 'Password' | 'Phone';
type ModifyItem = 'Email' | 'MFA' | 'Password' | 'Phone';

interface SafeForm {
  code: string;
  codeId: string;
  confirmNewPassword: string;
  email: string;
  newPassword: string;
  phone: string;
  type: string;
  verifyCode: string;
}

interface SafeItem {
  label: string;
  value: SafeItemType;
}

interface MfaItem {
  label: string;
  value: string;
}

interface CredentialItem {
  editing: boolean;
  editName: string;
  id: string;
  name: string;
}

const message = useMessage();
const router = useRouter();
const authStore = useAuthStore();

/** 行标签含译文，用 computed 保证切换语言后即时刷新 */
const safeItems = computed<SafeItem[]>(() => [
  { label: t('account.safeInfo.phone'), value: 'Phone' },
  { label: t('account.safeInfo.email'), value: 'Email' },
  { label: t('account.safeInfo.password'), value: 'Password' },
]);

const mfaItems = computed<MfaItem[]>(() => [
  { label: 'TOTP', value: 'TOTP' },
  { label: t('account.safeInfo.email'), value: 'Email' },
  { label: t('account.safeInfo.sms'), value: 'SMS' },
]);

const safeForm = reactive<SafeForm>({
  code: '',
  codeId: '',
  confirmNewPassword: '',
  email: '',
  newPassword: '',
  phone: '',
  type: '',
  verifyCode: '',
});

const curModifyItem = ref<'' | ModifyItem>('');
const curDisableMfa = ref('');
const showVerifyModal = ref(false);
const submitting = ref(false);

const creds = ref<CredentialItem[]>([]);

/** 当前应用是否配置了对应验证码渠道（决定 SendCode 是否禁用验证码输入） */
const hasEmailProvider = computed(() =>
  (props.application?.providerItems ?? []).some((item) => item.type === 'Email'),
);
const hasPhoneProvider = computed(() =>
  (props.application?.providerItems ?? []).some((item) => item.type === 'SMS'),
);
/** 图形 / 行为验证码提供商，交给 SendCode 内嵌的 Captcha 使用 */
const captchaProvider = computed(() =>
  (props.application?.providers ?? []).find((item) => item.type === 'Captcha'),
);

// ---------------------------------------------------------------------------
// 密码 / 邮箱 / 手机号
// ---------------------------------------------------------------------------

function resetForm() {
  safeForm.code = '';
  safeForm.codeId = '';
  safeForm.confirmNewPassword = '';
  safeForm.email = '';
  safeForm.newPassword = '';
  safeForm.phone = '';
  safeForm.type = '';
  safeForm.verifyCode = '';
}

/** 列表行右侧的当前值：密码不显示明文，只说明「已设置」 */
function currentValue(type: SafeItemType): string {
  if (type === 'Password') return t('account.safeInfo.set');
  const value = type === 'Email' ? props.userInfo.email : props.userInfo.phone;
  return value || t('account.safeInfo.unset');
}

/** 点「设置」：清空表单、记住要改的项，先弹二次校验 */
function openModify(type: SafeItemType) {
  resetForm();
  curModifyItem.value = type;
  curDisableMfa.value = '';
  showVerifyModal.value = true;
}

function handleCancelEdit() {
  showVerifyModal.value = false;
  curModifyItem.value = '';
  curDisableMfa.value = '';
  resetForm();
}

function handleVerifyVisibility(show: boolean) {
  // 关闭图标、遮罩和 Esc 均会发出 update:show(false)。验证成功由父组件主动收起。
  if (!show) handleCancelEdit();
}

async function handleAfterVerifyUser(verifyId: string) {
  if (!showVerifyModal.value || !curModifyItem.value) return;
  if (!verifyId.trim()) {
    message.error(t('account.validation.verifyExpired'));
    return;
  }
  if (curModifyItem.value === 'MFA') {
    await handleDisableMfa(verifyId);
    return;
  }
  safeForm.verifyCode = verifyId;
  showVerifyModal.value = false;
}

/** 邮箱 / 手机号发送验证码（SendCode 组件回调） */
async function resendCode(captchaId: string, captchaCode: string) {
  const isEmail = curModifyItem.value === 'Email';
  const { mfaEnableId } = await sendVerificationCodeApi({
    applicationId: props.application?.id,
    authType: isEmail ? 'Email' : 'SMS',
    captchaCode,
    captchaId,
    destination: isEmail ? safeForm.email.trim() : safeForm.phone.trim(),
    purpose: isEmail ? 'ChangeEmail' : 'ChangePhone',
  });
  safeForm.codeId = mfaEnableId ?? '';
  message.success(t('account.safeInfo.codeSent'));
}

async function handleSafeSubmit(type: SafeItemType) {
  if (!safeForm.verifyCode) {
    message.error(t('account.validation.verifyExpired'));
    handleCancelEdit();
    return;
  }

  if (type === 'Password') {
    if (!safeForm.newPassword) {
      message.error(t('account.validation.newPasswordRequired'));
      return;
    }
    if (safeForm.newPassword !== safeForm.confirmNewPassword) {
      message.error(t('account.validation.passwordMismatch'));
      return;
    }
  } else {
    const destination = type === 'Email' ? safeForm.email.trim() : safeForm.phone.trim();
    if (!destination) {
      message.error(
        type === 'Email'
          ? t('account.validation.newEmailRequired')
          : t('account.validation.newPhoneRequired'),
      );
      return;
    }
    if (!safeForm.code) {
      message.error(t('account.validation.codeRequired'));
      return;
    }
    // 后端用 codeId 定位验证码票据，没先发码就提交必然被判「验证码错误或已失效」
    if (!safeForm.codeId) {
      message.error(t('account.validation.sendCodeFirst'));
      return;
    }
  }

  submitting.value = true;
  try {
    const payload: Record<string, unknown> = {
      ...safeForm,
      email: safeForm.email.trim(),
      phone: safeForm.phone.trim(),
      type,
    };
    await updateUserSafeInfoApi(payload);
    message.success(t('account.safeInfo.modifiedRelogin'));
    await authStore.logoutLocal(false);
  } catch {
    // 请求层已统一提示错误
  } finally {
    submitting.value = false;
  }
}

// ---------------------------------------------------------------------------
// MFA
// ---------------------------------------------------------------------------

function isMfaEnabled(type: string): boolean {
  if (type === 'TOTP') return Boolean(props.userInfo.enableTotpMfa);
  if (type === 'Email') return Boolean(props.userInfo.enableEmailMfa);
  if (type === 'SMS') return Boolean(props.userInfo.enablePhoneMfa);
  return false;
}

function goEnableMfa(type: string) {
  void router.push({ name: 'EnableMfa', params: { mfaType: type } });
}

function openDisableMfa(type: string) {
  resetForm();
  curModifyItem.value = 'MFA';
  curDisableMfa.value = type;
  showVerifyModal.value = true;
}

async function handleDisableMfa(verifyId: string) {
  const mfaType = curDisableMfa.value;
  try {
    await disableMfaApi({
      authType: mfaType,
      cacheOptionId: verifyId,
      requestValue: 'h',
    });
    showVerifyModal.value = false;
    message.success(t('account.mfa.disabledRelogin'));
    await authStore.logoutLocal(false);
  } catch {
    showVerifyModal.value = false;
    message.error(t('account.mfa.disableFailed'));
  } finally {
    curDisableMfa.value = '';
    curModifyItem.value = '';
  }
}

async function handleSetPreferred(type: string) {
  try {
    await setPreferredMfaApi({ preferredMfa: type });
    message.success(t('account.mfa.setPreferredSuccess'));
    emit('refresh');
  } catch {
    message.error(t('account.mfa.setPreferredFailed'));
  }
}

// ---------------------------------------------------------------------------
// 通行密钥
// ---------------------------------------------------------------------------

async function loadCredentials() {
  try {
    const list = await getUserCredentialsApi();
    creds.value = (list ?? []).map((item) => ({
      editing: false,
      editName: item.name ?? '',
      id: item.id,
      name: item.name ?? '',
    }));
  } catch {
    // 请求层已统一提示错误
  }
}

function goAddPasskey() {
  void router.push({ name: 'AddPasskey' });
}

function startEditCredential(item: CredentialItem) {
  item.editName = item.name;
  item.editing = true;
}

function cancelEditCredential(item: CredentialItem) {
  item.editing = false;
}

async function submitCredentialName(item: CredentialItem) {
  const name = item.editName.trim();
  if (!name) {
    message.error(t('account.passkey.nameRequired'));
    return;
  }
  try {
    await updateCredentialNameApi({ id: item.id, name, publicKey: '', userId: '' });
    item.name = name;
    item.editing = false;
    message.success(t('account.passkey.renameSuccess'));
  } catch {
    message.error(t('account.passkey.renameFailed'));
  }
}

async function removeCredential(item: CredentialItem) {
  try {
    await removeCredentialApi({ id: item.id });
    message.success(t('account.passkey.deleteSuccess'));
    await loadCredentials();
  } catch {
    message.error(t('account.passkey.deleteFailed'));
  }
}

onMounted(() => {
  void loadCredentials();
});
</script>

<template>
  <NFlex class="m-6 safe-info" vertical :size="18">
    <NModal
      :show="showVerifyModal"
      preset="dialog"
      :title="t('account.safeInfo.verifyTitle')"
      @update:show="handleVerifyVisibility"
    >
      <VerifyUserPanel
        v-if="showVerifyModal"
        :type="curModifyItem"
        @after-verify-user="handleAfterVerifyUser"
      />
    </NModal>

    <section class="safe-section">
      <NH2>{{ t('account.safeInfo.passwordSection') }}</NH2>
      <div class="safe-rows">
        <template v-for="item in safeItems" :key="item.value">
          <div class="safe-row">
            <span class="safe-row__label">{{ item.label }}</span>
            <span class="safe-row__value">{{ currentValue(item.value) }}</span>
            <NButton
              v-if="curModifyItem !== item.value"
              secondary
              size="small"
              type="primary"
              @click="openModify(item.value)"
            >
              {{ t('account.safeInfo.setup') }}
            </NButton>
          </div>

          <NCard
            v-if="curModifyItem === item.value && !showVerifyModal && safeForm.verifyCode"
            class="safe-row__editor"
            size="small"
          >
            <SendCode
              v-if="item.value === 'Phone'"
              v-model:code="safeForm.code"
              v-model:value="safeForm.phone"
              :application-id="application?.id"
              :captcha-provider="captchaProvider"
              :disable-code-input="!hasPhoneProvider"
              :resend="resendCode"
              type="SMS"
            />
            <SendCode
              v-else-if="item.value === 'Email'"
              v-model:code="safeForm.code"
              v-model:value="safeForm.email"
              :application-id="application?.id"
              :captcha-provider="captchaProvider"
              :disable-code-input="!hasEmailProvider"
              :resend="resendCode"
              type="Email"
            />
            <template v-else>
              <NInput
                v-model:value="safeForm.newPassword"
                class="mt-2"
                :placeholder="t('account.safeInfo.newPasswordPlaceholder')"
                show-password-on="mousedown"
                type="password"
              />
              <NInput
                v-model:value="safeForm.confirmNewPassword"
                class="mt-2"
                :placeholder="t('account.safeInfo.confirmPasswordPlaceholder')"
                show-password-on="mousedown"
                type="password"
              />
            </template>
            <NSpace class="mt-4" justify="end">
              <NButton
                :loading="submitting"
                secondary
                size="small"
                type="primary"
                @click="handleSafeSubmit(item.value)"
              >
                {{ t('common.submit') }}
              </NButton>
              <NButton secondary size="small" type="error" @click="handleCancelEdit">
                {{ t('common.cancel') }}
              </NButton>
            </NSpace>
          </NCard>
        </template>
      </div>
    </section>

    <section class="safe-section">
      <div class="safe-section__head">
        <NH2>{{ t('account.passkey.sectionTitle') }}</NH2>
        <NButton secondary size="small" type="success" @click="goAddPasskey">
          {{ t('account.passkey.add') }}
        </NButton>
      </div>
      <NList bordered size="small">
        <NEmpty
          v-if="creds.length === 0"
          class="safe-empty"
          :description="t('account.passkey.empty')"
        />
        <NListItem v-for="item in creds" :key="item.id">
          <template v-if="!item.editing">
            {{ item.name }}
          </template>

          <NInput v-else v-model:value="item.editName" size="small" />
          <template #suffix>
            <NSpace :size="8" style="width: max-content">
              <template v-if="!item.editing">
                <NButton secondary size="small" type="primary" @click="startEditCredential(item)">
                  {{ t('account.passkey.rename') }}
                </NButton>
                <NPopconfirm @positive-click="removeCredential(item)">
                  <template #trigger>
                    <NButton secondary size="small" type="error">
                      {{ t('common.delete') }}
                    </NButton>
                  </template>
                  {{ t('account.passkey.deleteConfirm', { name: item.name }) }}
                </NPopconfirm>
              </template>
              <template v-else>
                <NButton secondary size="small" type="primary" @click="submitCredentialName(item)">
                  {{ t('common.submit') }}
                </NButton>
                <NButton secondary size="small" @click="cancelEditCredential(item)">
                  {{ t('common.cancel') }}
                </NButton>
              </template>
            </NSpace>
          </template>
        </NListItem>
      </NList>
    </section>

    <section class="safe-section">
      <NH2>{{ t('account.mfa.sectionTitle') }}</NH2>
      <NList bordered size="small">
        <NListItem v-for="item in mfaItems" :key="item.value">
          <div class="safe-mfa">
            <span class="safe-mfa__label">{{ item.label }}</span>
            <NTag v-if="isMfaEnabled(item.value)" :bordered="false" size="small" type="success">
              {{ t('account.mfa.configured') }}
            </NTag>
            <NTag
              v-if="userInfo.preferredMfaType === item.value"
              :bordered="false"
              size="small"
              type="info"
            >
              {{ t('account.mfa.preferred') }}
            </NTag>
          </div>
          <template #suffix>
            <NButton
              v-if="!isMfaEnabled(item.value)"
              secondary
              size="small"
              type="primary"
              @click="goEnableMfa(item.value)"
            >
              {{ t('common.enable') }}
            </NButton>
            <NSpace v-else :size="8" style="width: max-content">
              <NButton
                v-if="userInfo.preferredMfaType !== item.value"
                secondary
                size="small"
                type="info"
                @click="handleSetPreferred(item.value)"
              >
                {{ t('account.mfa.setPreferred') }}
              </NButton>
              <NButton secondary size="small" type="error" @click="openDisableMfa(item.value)">
                {{ t('account.mfa.disable') }}
              </NButton>
            </NSpace>
          </template>
        </NListItem>
      </NList>
    </section>
  </NFlex>
</template>
<style lang="scss" scoped>
.safe-section {
  display: flex;
  flex-direction: column;
  gap: 10px;

  /* 分区标题吃了默认外边距后和列表贴得太开，这里统一收紧 */
  :deep(.n-h2) {
    margin: 0;
  }
}

.safe-section__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

/* 密码安保：标签 / 当前值 / 操作 一行读完，避免旧版「值掉到第二行 + 按钮飞到最右」 */
.safe-rows {
  overflow: hidden;
  border: 1px solid var(--app-border);
  border-radius: 8px;
}

.safe-row {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 10px 14px;

  & + .safe-row {
    border-top: 1px solid var(--app-border);
  }
}

.safe-row__label {
  width: 88px;
  flex: 0 0 88px;
  color: var(--app-text);
  font-size: 13px;
  font-weight: 600;
}

.safe-row__value {
  min-width: 0;
  flex: 1;
  color: var(--app-text-muted);
  font-size: 13px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.safe-row__editor {
  margin: 0 10px 10px;
}

.safe-empty {
  padding: 16px 0;
}

.safe-mfa {
  display: flex;
  align-items: center;
  gap: 8px;
}

.safe-mfa__label {
  color: var(--app-text);
  font-size: 13px;
  font-weight: 600;
}
</style>
