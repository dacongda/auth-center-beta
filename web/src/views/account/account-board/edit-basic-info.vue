<script lang="ts" setup>
import type { UploadFileInfo } from 'naive-ui';
import type { User } from '@/types/models';

import { computed, ref, watch } from 'vue';

import {
  NAvatar,
  NButton,
  NCard,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NSpace,
  NSwitch,
  NTag,
  NUpload,
  useMessage,
} from 'naive-ui';
// 显式引用包内 ESM 产物：包自带 typings 在 moduleResolution=bundler 下会报 TS7016，
// 类型由 src/types/vue-cropper.d.ts 的环境声明提供。
import { VueCropper } from 'vue-cropper/dist/vue-cropper.es.js';

import 'vue-cropper/dist/index.css';

import { updateUserApi, updateUserAvatarApi } from '@/api';
import { t } from '@/locales';
import { useUserStore } from '@/stores/user';
import { businessRoles } from '@/utils/group';

defineOptions({ name: 'EditBasicInfo' });

/**
 * 基础信息。
 *
 * 表单结构与旧版（ui/apps/web-naive 的 account-board/edit-basic-info.vue）逐项对齐：
 * 头像 / ID / 姓名 / 管理员 / 归属群组 / 角色组 / 继承角色组 + 底部「更新」。
 * 差异点只有两个，且都是新版补齐的行为：
 * - 旧版的「更新」按钮没有绑定事件（点不动），这里接到 updateUserApi 真正保存姓名；
 * - 头像仍走旧版的 vue-cropper 裁剪弹窗（固定 1:1、auto-crop、输出 webp），
 *   只是上传成功后额外刷新全局用户 store，让右上角头像同步。
 */
const props = defineProps<{
  groupName: string;
  inheritRoles: string[];
  userInfo: User;
}>();

const emit = defineEmits<{ refresh: [] }>();

const MAX_AVATAR_SIZE = 2 * 1024 * 1024;

const message = useMessage();
const userStore = useUserStore();

const avatarFileList = ref<UploadFileInfo[]>([]);
const originAvatarFile = ref<string>();
const showCropper = ref(false);
const uploading = ref(false);

/** vue-cropper 只用到 getCropBlob，这里给出最小类型，避免把组件实例标成 any */
const cropperRef = ref<null | { getCropBlob: (cb: (blob: Blob) => void) => void }>(null);

const cropOption = {
  outputType: 'webp',
  size: 1,
};

const name = ref(props.userInfo.name ?? '');
const saving = ref(false);

const dirty = computed(() => name.value.trim() !== (props.userInfo.name ?? ''));

watch(
  () => props.userInfo.name,
  (value) => {
    name.value = value ?? '';
  },
);

function resetAvatarPicker() {
  showCropper.value = false;
  originAvatarFile.value = undefined;
  avatarFileList.value = [];
}

function handleBeforeUpload(options: { file: UploadFileInfo }) {
  if ((options.file.file?.size ?? 0) > MAX_AVATAR_SIZE) {
    message.error(t('account.basicInfo.avatarTooLarge'));
    return false;
  }
  return true;
}

/** 选中文件后先本地预览 + 弹裁剪框，确认后才真正上传 */
function handleAvatarSelect(options: { fileList: UploadFileInfo[] }) {
  const file = options.fileList[0]?.file;
  if (!file) return;

  const reader = new FileReader();
  reader.readAsDataURL(file);
  reader.addEventListener('load', () => {
    originAvatarFile.value = reader.result as string;
    showCropper.value = true;
  });
}

function handleChangeAvatar() {
  cropperRef.value?.getCropBlob((data: Blob) => {
    const file = new File([data], 'avatar.webp', { type: 'image/webp' });
    uploading.value = true;
    updateUserAvatarApi(file)
      .then(() => {
        message.success(t('account.basicInfo.avatarSuccess'));
        resetAvatarPicker();
        emit('refresh');
      })
      .catch(() => {
        message.error(t('account.basicInfo.avatarFailed'));
      })
      .finally(() => {
        uploading.value = false;
      });
  });
}

async function handleSave() {
  const value = name.value.trim();
  if (!value) {
    message.error(t('account.basicInfo.nameRequired'));
    return;
  }
  if (!dirty.value) {
    message.info(t('account.basicInfo.nameUnchanged'));
    return;
  }

  saving.value = true;
  try {
    await updateUserApi({ id: props.userInfo.id, name: value });
    message.success(t('account.basicInfo.saveSuccess'));
    emit('refresh');
  } catch {
    // 请求层已统一提示错误
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <div>
    <NForm class="m-6" label-placement="left" label-width="90">
      <NFormItem :label="t('account.basicInfo.avatar')">
        <NSpace>
          <NAvatar :size="96" :src="userInfo.avatar || userStore.avatar || undefined" />
          <NUpload
            v-model:file-list="avatarFileList"
            accept="image/png, image/jpeg, image/webp"
            :default-upload="false"
            list-type="image-card"
            :max="1"
            @before-upload="handleBeforeUpload"
            @change="handleAvatarSelect"
          >
            {{ t('account.basicInfo.uploadAvatar') }}
          </NUpload>
        </NSpace>
      </NFormItem>

      <NFormItem label="ID">
        <NInput :value="userInfo.id" disabled />
      </NFormItem>

      <NFormItem :label="t('account.basicInfo.name')">
        <NInput v-model:value="name" :placeholder="t('account.basicInfo.namePlaceholder')" />
      </NFormItem>

      <NFormItem :label="t('account.basicInfo.admin')">
        <NSwitch :value="userStore.isAdmin" disabled />
      </NFormItem>

      <NFormItem :label="t('account.basicInfo.group')">
        {{ groupName || (userInfo.groupId ? `#${userInfo.groupId}` : t('account.basicInfo.noGroup')) }}
      </NFormItem>

      <NFormItem :label="t('account.basicInfo.roles')">
        <NTag
          v-for="(role, idx) in businessRoles(userInfo.personalRoles)"
          :key="idx"
          :bordered="false"
          type="info"
        >
          {{ role }}
        </NTag>
      </NFormItem>

      <NFormItem :label="t('account.basicInfo.inheritRoles')">
        <NTag
          v-for="(role, idx) in inheritRoles ?? []"
          :key="idx"
          :bordered="false"
          type="info"
        >
          {{ role }}
        </NTag>
      </NFormItem>

      <NFormItem label=" ">
        <NSpace class="w-full" reverse>
          <NButton :loading="saving" type="primary" @click="handleSave">
            {{ t('account.basicInfo.update') }}
          </NButton>
        </NSpace>
      </NFormItem>
    </NForm>

    <NModal
      :show="showCropper"
      :style="{ height: '500px', width: '600px' }"
      @close="resetAvatarPicker"
    >
      <NCard
        :bordered="false"
        :style="{ width: '600px' }"
        :title="t('account.basicInfo.cropTitle')"
      >
        <VueCropper
          v-if="originAvatarFile"
          ref="cropperRef"
          auto-crop
          :can-move="false"
          :can-scale="false"
          fixed
          :fixed-number="[1, 1]"
          :img="originAvatarFile"
          :output-size="cropOption.size"
          :output-type="cropOption.outputType"
        />
        <template #footer>
          <NSpace justify="end">
            <NButton :loading="uploading" type="primary" @click="handleChangeAvatar">
              {{ t('common.confirm') }}
            </NButton>
            <NButton @click="resetAvatarPicker">{{ t('common.cancel') }}</NButton>
          </NSpace>
        </template>
      </NCard>
    </NModal>
  </div>
</template>
