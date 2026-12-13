import dayjs from 'dayjs';

/** 日期时间格式化，空值返回 '-' */
export function formatDateTime(
  value?: null | string | number,
  template = 'YYYY-MM-DD HH:mm:ss',
): string {
  if (value === null || value === undefined || value === '') return '-';
  const date = dayjs(value);
  return date.isValid() ? date.format(template) : '-';
}

/** 日期格式化 */
export function formatDate(value?: null | string | number): string {
  return formatDateTime(value, 'YYYY-MM-DD');
}

/** 单行表格文本：超长截断交给 CSS，这里只做空值兜底 */
export function displayText(value?: null | string | number): string {
  if (value === null || value === undefined || value === '') return '-';
  return String(value);
}
