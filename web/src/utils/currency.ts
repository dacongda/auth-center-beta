/** 无小数位的币种。 */
const ZERO_DECIMAL_CURRENCIES = new Set([
  'BIF', 'CLP', 'DJF', 'GNF', 'ISK', 'JPY', 'KMF', 'KRW', 'PYG', 'RWF', 'UGX', 'UYI', 'VND', 'VUV', 'XAF', 'XOF', 'XPF',
]);

/** 三位小数币种。 */
const THREE_DECIMAL_CURRENCIES = new Set(['BHD', 'IQD', 'JOD', 'KWD', 'LYD', 'OMR', 'TND']);

/** 币种最小货币单位对应的小数位数，默认 2 位。 */
export function currencyDigits(currency: string): number {
  const code = currency.toUpperCase();
  if (ZERO_DECIMAL_CURRENCIES.has(code)) return 0;
  if (THREE_DECIMAL_CURRENCIES.has(code)) return 3;
  return 2;
}

/** 将最小货币单位金额格式化为展示文本，如 ¥12.34 / 12.34 USD。 */
export function formatAmount(amountMinor: number, currency: string): string {
  const code = currency.toUpperCase();
  const digits = currencyDigits(code);
  const safe = Number.isFinite(amountMinor) ? Math.trunc(amountMinor) : 0;
  const value = digits === 0 ? String(safe) : (safe / 10 ** digits).toFixed(digits);
  return code === 'CNY' ? `¥${value}` : `${value} ${code}`;
}
