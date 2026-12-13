import type { DataTableColumns } from 'naive-ui';
import type { Router } from 'vue-router';

import type { Translate } from '@/locales';
import type { User } from '@/types/models';

import { h } from 'vue';

import { NButton, NPopconfirm, NSpace, NTag } from 'naive-ui';

/**
 * 用户列表行：后端 /user/list 直接投影出 groupName（不是嵌套的 group 对象），
 * 在 User 模型上补一个可选字段，避免列渲染里到处做类型断言。
 */
export interface UserRow extends User {
  groupName?: null | string;
}

export interface UserColumnHandlers {
  t: Translate;
  onDelete: (row: UserRow) => void;
  onEdit: (row: UserRow) => void;
}

/** 用户列表列定义（对应旧版表格 columns，isAdmin 由旧版 slot 改为 render） */
export function getUserColumns(
  handlers: UserColumnHandlers,
): DataTableColumns<UserRow> {
  const { t } = handlers;
  return [
    { key: 'id', title: t('users.columns.id'), width: 160 },
    { key: 'name', minWidth: 140, title: t('users.columns.name') },
    { ellipsis: { tooltip: true }, key: 'email', minWidth: 200, title: t('users.columns.email') },
    { key: 'phone', minWidth: 150, title: t('users.columns.phone') },
    { key: 'groupName', minWidth: 140, title: t('users.columns.groupName') },
    {
      key: 'isAdmin',
      title: t('users.columns.isAdmin'),
      width: 110,
      render: (row) =>
        h(
          NTag,
          { bordered: false, size: 'small', type: row.isAdmin ? 'success' : 'default' },
          () => (row.isAdmin ? t('users.type.admin') : t('users.type.user')),
        ),
    },
    {
      fixed: 'right',
      key: 'action',
      title: t('common.actions'),
      align: 'center',
      titleAlign: 'center',
      width: 130,
      render: (row) =>
        h(NSpace, { justify: 'center' }, () => [
          h(
            NButton,
            {
              onClick: () => handlers.onEdit(row),
              text: true,
              type: 'primary',
            },
            () => t('common.edit'),
          ),
          h(
            NPopconfirm,
            { onPositiveClick: () => handlers.onDelete(row) },
            {
              default: () => t('users.list.deleteConfirm', { name: row.name }),
              trigger: () =>
                h(NButton, { text: true, type: 'error' }, () => t('common.delete')),
            },
          ),
        ]),
    },
  ];
}

/** 跳转新增用户（路由 name 与 router/routes/management.ts 对齐） */
export function goAddUser(router: Router): void {
  void router.push({ name: 'AddUser' });
}

/** 跳转编辑用户 */
export function goEditUser(router: Router, row: Pick<UserRow, 'id'>): void {
  void router.push({ name: 'EditUser', params: { id: row.id } });
}
