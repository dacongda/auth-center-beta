import type { DataTableColumns } from 'naive-ui';
import type { Router } from 'vue-router';

import type { Translate } from '@/locales';
import type { Cert } from '@/types/models';

import { h } from 'vue';

import { NButton, NPopconfirm, NSpace } from 'naive-ui';

export interface CertColumnHandlers {
  t: Translate;
  onDelete: (row: Cert) => void;
  onEdit: (row: Cert) => void;
}

/** 证书列表列定义（对应旧版表格 columns） */
export function getCertColumns(
  handlers: CertColumnHandlers,
): DataTableColumns<Cert> {
  const { t } = handlers;
  return [
    { key: 'id', title: t('certs.columns.id'), width: 80 },
    { key: 'name', minWidth: 200, title: t('certs.columns.name') },
    { key: 'bitSize', title: t('certs.columns.bitSize'), width: 110 },
    {
      key: 'cryptoAlgorithm',
      title: t('certs.columns.cryptoAlgorithm'),
      width: 170,
    },
    {
      key: 'cryptoSHASize',
      title: t('certs.columns.cryptoSHASize'),
      width: 160,
    },
    {
      fixed: 'right',
      key: 'action',
      title: t('certs.columns.action'),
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
              default: () => t('certs.list.deleteConfirm', { name: row.name }),
              trigger: () =>
                h(NButton, { text: true, type: 'error' }, () =>
                  t('common.delete'),
                ),
            },
          ),
        ]),
    },
  ];
}

/** 跳转新增证书 */
export function goAddCert(router: Router): void {
  void router.push({ name: 'AddCert' });
}

/** 跳转编辑证书 */
export function goEditCert(router: Router, row: Pick<Cert, 'id'>): void {
  void router.push({ name: 'EditCert', params: { id: row.id } });
}
