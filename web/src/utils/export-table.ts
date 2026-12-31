import type { DataTableBaseColumn, DataTableColumn, DataTableColumns } from 'naive-ui';

import type { Translate } from '@/locales';

// 只允许管理列表中明确可导出的字段。不能遍历接口返回的行对象：其中可能含有凭据。
const exportKeys = new Set([
  'id', 'name', 'displayName', 'clientId', 'type', 'subType',
  'bitSize', 'cryptoAlgorithm', 'cryptoSHASize',
  'index', 'parentId', 'topId', 'parentChain',
  'email', 'phone', 'groupName', 'virtualGroupNames', 'isAdmin',
  'userId', 'loginType', 'loginMethod', 'loginApplication', 'loginIp', 'loginVia',
  'occurredAt', 'operation', 'targetId', 'outcome', 'ipAddress', 'method', 'statusCode', 'traceId',
]);

export function canExportColumn<T>(
  column: DataTableColumn<T>,
): column is DataTableBaseColumn<T> & { key: string; title: string } {
  return 'key' in column && !('children' in column)
    && column.allowExport !== false && typeof column.title === 'string'
    && typeof column.key === 'string' && exportKeys.has(column.key);
}

function csvCell(value: unknown): string {
  let text = typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean'
    ? String(value) : '';
  // 引号只解决分隔符问题。另将可能被电子表格解释为公式的值强制标为文本。
  if (/^[\s\p{Cc}\p{Cf}]*[=+@\-\t\r\n\uFF1D\uFF0B\uFF0D\uFF20]/u.test(text)) {
    text = `'${text}`;
  }
  return `"${text.replaceAll('"', '""')}"`;
}

/** 传入当前可见列和当前页行，不执行额外查询。 */
export function buildTableCsv<T extends Record<string, unknown>>(
  columns: DataTableColumns<T>,
  rows: readonly T[],
  t: Translate,
  offset = 0,
): string {
  const fields = columns.filter(canExportColumn<T>);
  if (!fields.length || !rows.length) return '';
  const lines = [fields.map(({ title }) => csvCell(title)).join(',')];
  rows.forEach((row, index) => {
    lines.push(fields.map(({ key }) => {
      if (key === 'index') return csvCell(offset + index + 1);
      if (key === 'isAdmin') return csvCell(row.isAdmin ? t('users.type.admin') : t('users.type.user'));
      if (key === 'virtualGroupNames' && Array.isArray(row.virtualGroupNames)) return csvCell(row.virtualGroupNames.join('; '));
      return csvCell(row[key]);
    }).join(','));
  });
  return `\uFEFF${lines.join('\r\n')}\r\n`;
}

export function tableCsvFilename(title: string, page: number): string {
  const name = title.replace(/[<>:"/\\|?*\p{Cc}\p{Cf}]+/gu, '-').replace(/^[.\s-]+|[.\s-]+$/g, '');
  return `${name || 'HuiPass'}-${page}-${Date.now()}.csv`;
}

export function downloadTableCsv(csv: string, filename: string): void {
  if (!csv) return;
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
  link.download = filename;
  document.body.append(link);
  try {
    link.click();
  } finally {
    link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }
}
