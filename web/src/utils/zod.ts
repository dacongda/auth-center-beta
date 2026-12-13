import { z } from 'zod';

import { t } from '@/locales';

/**
 * 把 zod 内置的英文默认提示接入 i18n。
 *
 * 各表单 schema 显式传入的 message（例如 `z.string().min(1, t('...'))`）优先于这里；
 * 这里只兜底 `z.string().email()`、`z.number()` 这类没写 message 的场景，
 * 避免中文界面里冒出 "Required" / "Invalid email"。
 */
export function setupZodErrorMap(): void {
  z.setErrorMap((issue, ctx) => {
    switch (issue.code) {
      case z.ZodIssueCode.invalid_type:
        return {
          message:
            issue.received === 'undefined'
              ? t('validation.required')
              : t('validation.invalidType'),
        };
      case z.ZodIssueCode.invalid_string:
        if (issue.validation === 'email') {
          return { message: t('validation.email') };
        }
        if (issue.validation === 'url') {
          return { message: t('validation.invalidUrl') };
        }
        return { message: t('validation.invalidFormat') };
      case z.ZodIssueCode.too_small:
        if (issue.type === 'string') {
          return { message: t('validation.tooShort', { min: issue.minimum }) };
        }
        return { message: t('validation.min', { min: issue.minimum }) };
      case z.ZodIssueCode.too_big:
        if (issue.type === 'string') {
          return { message: t('validation.tooLong', { max: issue.maximum }) };
        }
        return { message: t('validation.max', { max: issue.maximum }) };
      case z.ZodIssueCode.invalid_enum_value:
      case z.ZodIssueCode.invalid_literal:
        return { message: t('validation.invalidOption') };
      case z.ZodIssueCode.invalid_date:
        return { message: t('validation.invalidFormat') };
      case z.ZodIssueCode.not_multiple_of:
      case z.ZodIssueCode.not_finite:
        return { message: t('validation.integer') };
      default:
        return { message: ctx.defaultError };
    }
  });
}
