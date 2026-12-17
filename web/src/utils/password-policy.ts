import type { FormItemRule } from 'naive-ui';

import type { PasswordPolicySettings } from '@/types/models';

import { z } from 'zod';

import { t } from '@/locales';

export const DEFAULT_PASSWORD_MIN_LENGTH = 8;
export const PASSWORD_MIN_LENGTH_LIMIT = 64;
export const PASSWORD_CHARACTER_CLASSES = ['uppercase', 'lowercase', 'digit', 'special'] as const;
const PASSWORD_MAX_BYTES = 72;

type CharacterClass = (typeof PASSWORD_CHARACTER_CLASSES)[number];

const hasMinLength = (value: string, minLength: number) => Array.from(value).length >= minLength;
const characterPatterns: Record<CharacterClass, RegExp> = {
  uppercase: /[A-Z]/,
  lowercase: /[a-z]/,
  digit: /[0-9]/,
  special: /[\p{P}\p{S}]/u,
};

/** Missing rules use the default; an explicit empty list keeps only the length rule. */
export function requiredPasswordCharacters(value?: ReadonlyArray<number | string> | null) {
  return value == null ? [...PASSWORD_CHARACTER_CLASSES] : PASSWORD_CHARACTER_CLASSES.filter((rule) => value.includes(rule));
}

export function passwordCharacterRequirement(rule: CharacterClass) {
  return t(`auth.passwordPolicy.${rule}`);
}

function getPasswordRequirements(policy?: PasswordPolicySettings | null) {
  const minLength = policy?.passwordMinLength ?? DEFAULT_PASSWORD_MIN_LENGTH;
  return [
    { key: 'length' as const, text: t('auth.passwordPolicy.minLength', { minLength }), test: (value: string) => hasMinLength(value, minLength) },
    ...requiredPasswordCharacters(policy?.passwordRequiredCharacters).map((rule) => ({
      key: rule,
      text: passwordCharacterRequirement(rule),
      test: (value: string) => characterPatterns[rule].test(value),
    })),
  ] as const;
}

export function checkPasswordRequirements(value: string, policy?: PasswordPolicySettings | null) {
  return getPasswordRequirements(policy).map(({ key, text, test }) => ({ key, text, met: test(value) }));
}

export function passwordPolicySchema(policy?: PasswordPolicySettings | null) {
  const [length, ...characters] = getPasswordRequirements(policy);
  return z.string()
    .refine((value) => /\P{White_Space}/u.test(value), t('auth.passwordTip'))
    .refine(length.test, length.text)
    .refine((value) => new TextEncoder().encode(value).length <= PASSWORD_MAX_BYTES, t('validation.passwordMaxBytes'))
    .superRefine((value, context) => {
      const missing = characters.find(({ test }) => !test(value));
      if (missing) context.addIssue({ code: 'custom', message: missing.text });
    });
}

/** NInput triggers these Naive UI rules while the user is typing. */
export function passwordPolicyRule(getPolicy: () => PasswordPolicySettings | null): FormItemRule {
  return {
    trigger: ['input', 'blur'],
    validator: (_rule, value) => {
      const result = passwordPolicySchema(getPolicy()).safeParse(value);
      return result.success || new Error(result.error.issues[0].message);
    },
  };
}
