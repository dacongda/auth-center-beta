import type { DataTableColumns } from 'naive-ui';
import type { Router } from 'vue-router';

import type { UserRow } from '@/api/user';
import type { Translate } from '@/locales';

import { h } from 'vue';

import { NButton, NEllipsis, NPopconfirm, NPopover, NSpace, NTag } from 'naive-ui';

function renderVirtualGroups({ virtualGroupNames: names }: UserRow) {
  if (!names?.length) return '—';
  const tag = (name: string) => h(NTag, { key: name, type: 'warning', size: 'small', bordered: false },
    () => h(NEllipsis, { style: 'max-width: 136px' }, () => name));
  return h(NSpace, { size: 4, align: 'center' }, () => [
    ...names.slice(0, 2).map(tag),
    names.length > 2 && h(NPopover, { trigger: 'click', scrollable: true, style: 'max-width: 320px; max-height: 240px' }, {
      trigger: () => h(NButton, { text: true, size: 'small' }, () => `+${names.length - 2}`),
      default: () => h(NSpace, { size: 4 }, () => names.slice(2).map(tag)),
    }),
  ]);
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
    { key: 'id', title: t('users.columns.id'), width: 140 },
    { key: 'name', minWidth: 120, title: t('users.columns.name') },
    { key: 'groupName', minWidth: 120, title: t('users.columns.groupName') },
    { key: 'virtualGroupNames', minWidth: 200, title: t('users.columns.virtualGroupNames'), render: renderVirtualGroups },
    { ellipsis: { tooltip: true }, key: 'email', minWidth: 200, title: t('users.columns.email') },
    { key: 'phone', minWidth: 150, title: t('users.columns.phone') },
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
