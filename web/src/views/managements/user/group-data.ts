import type { DataTableColumns } from 'naive-ui';
import type { Ref } from 'vue';
import type { Router } from 'vue-router';

import type { Translate } from '@/locales';
import type { Group } from '@/types/models';
import type { FlatGroup } from '@/utils/group';

import { h } from 'vue';

import { NButton, NPopconfirm, NSpace, NTag, NTooltip } from 'naive-ui';

import AppIcon from '@/components/AppIcon.vue';

export type GroupRow = FlatGroup & { isVirtual?: boolean };

export interface GroupColumnContext {
  page: Ref<number>;
  pageSize: Ref<number>;
}

export interface GroupColumnHandlers {
  t: Translate;
  canEditPhysical: (row: GroupRow) => boolean;
  canAddChild: (row: GroupRow) => boolean;
  isExpanded: (row: GroupRow) => boolean;
  onToggle: (row: GroupRow) => void;
  onAddChild: (row: Group) => void;
  onDelete: (row: GroupRow) => void;
  onEdit: (row: GroupRow) => void;
}

/** parentChain（root/a/b）→ 层级深度，用于在扁平列表里做缩进 */
function groupDepth(row: Group): number {
  if (!row.parentChain) return 0;
  return row.parentChain.split('/').length - 1;
}

/** 群组按行分页，用 parentChain 缩进保持层级可读性。 */
export function getGroupColumns(
  context: GroupColumnContext,
  handlers: GroupColumnHandlers,
): DataTableColumns<GroupRow> {
  const { t } = handlers;
  return [
    {
      key: 'index',
      title: t('groups.columns.index'),
      width: 60,
      render: (_row, index) =>
        `${(context.page.value - 1) * context.pageSize.value + index + 1}`,
    },
    { key: 'id', title: t('groups.columns.id'), width: 80 },
    {
      key: 'name',
      minWidth: 180,
      title: t('groups.columns.name'),
      render: (row) => {
        const expanded = handlers.isExpanded(row);
        const label = t(expanded ? 'groups.list.collapse' : 'groups.list.expand', { name: row.name });
        return h(
          'span',
          { class: `group-name group-name--depth-${Math.min(groupDepth(row), 3)}` },
          [
            row.hasChildren
              ? h(NButton, {
                'aria-expanded': expanded,
                'aria-label': label,
                class: 'group-name__toggle',
                title: label,
                quaternary: true,
                size: 'tiny',
                onClick: () => handlers.onToggle(row),
              }, { icon: () => h(AppIcon, { icon: expanded ? 'chevron-down' : 'chevron-right', size: 16 }) })
              : h('span', { class: 'group-name__toggle' }),
            h(NTag, { size: 'small', bordered: false, type: row.isVirtual ? 'warning' : 'info' },
              () => t(row.isVirtual ? 'groups.list.virtual' : 'groups.list.physical')),
            h('span', row.name),
          ],
        );
      },
    },
    { key: 'parentId', title: t('groups.columns.parentId'), width: 100 },
    { key: 'topId', title: t('groups.columns.topId'), width: 90 },
    {
      ellipsis: { tooltip: true },
      key: 'parentChain',
      minWidth: 180,
      title: t('groups.columns.parentChain'),
    },
    {
      fixed: 'right',
      key: 'action',
      title: t('common.actions'),
      align: 'center',
      titleAlign: 'center',
      width: 300,
      render: (row) => {
        const editable = row.isVirtual || handlers.canEditPhysical(row);
        const canAddChild = !row.isVirtual && handlers.canAddChild(row);
        if (!editable && !canAddChild) return '—';
        const { hasChildren } = row;
        const actions = [
          editable && h(
            NButton,
            {
              onClick: () => handlers.onEdit(row),
              text: true,
              type: 'primary',
            },
            () => t('common.edit'),
          ),
          canAddChild && h(
            NButton,
            {
              onClick: () => handlers.onAddChild(row),
              text: true,
              type: 'primary',
            },
            () => t('groups.list.addChild'),
          ),
          editable && h(
            NPopconfirm,
            { onPositiveClick: () => handlers.onDelete(row) },
            {
              default: () => t(row.isVirtual ? 'virtualGroups.deleteConfirm' : 'groups.list.deleteConfirm', { name: row.name }),
              trigger: () =>
                h(
                  NTooltip,
                  { disabled: !hasChildren },
                  {
                    default: () => t('groups.list.deleteChildrenFirst'),
                    trigger: () =>
                      h(
                        NButton,
                        { disabled: hasChildren, text: true, type: 'error' },
                        () => t('common.delete'),
                      ),
                  },
                ),
            },
          ),
        ].filter(Boolean);
        return h(NSpace, { justify: 'center' }, () => actions);
      },
    },
  ];
}

/** 跳转新增群组；parentId 通过 query 传给表单（替代旧版 router state） */
export function goAddGroup(router: Router, parentId = 0): void {
  void router.push({
    name: 'AddGroup',
    query: parentId > 0 ? { parentId: String(parentId) } : undefined,
  });
}

/** 跳转编辑群组 */
export function goEditGroup(router: Router, row: Pick<Group, 'id'>): void {
  void router.push({ name: 'EditGroup', params: { id: row.id } });
}
