import type { ComputedRef, Ref } from 'vue';
import type { z } from 'zod';

import { computed, reactive, ref } from 'vue';

export interface UseZodFormReturn<T> {
  /** 表单数据（reactive，可直接 v-model:value 绑定） */
  model: T;
  /** 字段 → 错误信息 */
  errors: Ref<Record<string, string>>;
  /** 是否存在错误 */
  hasError: ComputedRef<boolean>;
  /** 整体校验，返回是否通过 */
  validate: () => boolean;
  /** 单字段校验（失焦时用），返回是否通过 */
  validateField: (field: string) => boolean;
  /** 清除某字段（或全部）错误 */
  clearError: (field?: string) => void;
  /** 交给 NFormItem 的 validation-status */
  status: (field: string) => 'error' | undefined;
  /** 交给 NFormItem 的 feedback */
  feedback: (field: string) => string | undefined;
  /** 重置为初始值 */
  reset: (values?: Partial<T>) => void;
}

/**
 * zod + Naive UI 表单的最小桥接：
 * 不引入 async-validator，也不做 schema→组件映射；只把 zod 的 issues 映射成
 * NFormItem 的 validation-status / feedback，保持表单写法直白。
 *
 * schema 可以传工厂函数：校验时才构建，提示文案因此能跟随当前语言，
 * 不会在模块加载时被固化成某一种语言。
 *
 * 用法：
 * ```ts
 * const form = useZodForm(
 *   () => z.object({ username: z.string().min(1, t('users.form.nameRequired')) }),
 *   { username: '' },
 * );
 * // <NFormItem :validation-status="form.status('username')" :feedback="form.feedback('username')">
 * ```
 */
export type ZodFormSchema<S extends z.ZodTypeAny> = S | (() => S);

export function useZodForm<S extends z.ZodTypeAny>(
  schema: ZodFormSchema<S>,
  initial?: Partial<z.infer<S>>,
): UseZodFormReturn<z.infer<S>> {
  type Model = z.infer<S>;

  const resolveSchema = (): S =>
    typeof schema === 'function' ? (schema as () => S)() : schema;

  const snapshot = { ...(initial ?? {}) } as Record<string, unknown>;
  const model = reactive(snapshot) as unknown as Model;
  const errors = ref<Record<string, string>>({});

  const hasError = computed(() => Object.keys(errors.value).length > 0);

  function collect(issues: z.ZodIssue[]): Record<string, string> {
    const map: Record<string, string> = {};
    for (const issue of issues) {
      const key = issue.path.join('.') || '_';
      // 每个字段只保留第一条错误，避免表单下方堆叠
      if (!map[key]) map[key] = issue.message;
    }
    return map;
  }

  function validate(): boolean {
    const result = resolveSchema().safeParse(model);
    if (result.success) {
      errors.value = {};
      return true;
    }
    errors.value = collect(result.error.issues);
    return false;
  }

  function validateField(field: string): boolean {
    const result = resolveSchema().safeParse(model);
    if (result.success) {
      clearError(field);
      return true;
    }
    const fieldIssues = result.error.issues.filter(
      (issue) => issue.path.join('.') === field,
    );
    if (fieldIssues.length === 0) {
      clearError(field);
      return true;
    }
    errors.value = { ...errors.value, [field]: fieldIssues[0]?.message ?? '' };
    return false;
  }

  function clearError(field?: string) {
    if (!field) {
      errors.value = {};
      return;
    }
    if (errors.value[field]) {
      const next = { ...errors.value };
      delete next[field];
      errors.value = next;
    }
  }

  function status(field: string): 'error' | undefined {
    return errors.value[field] ? 'error' : undefined;
  }

  function feedback(field: string): string | undefined {
    return errors.value[field];
  }

  function reset(values?: Partial<Model>) {
    const target = { ...(values ?? initial ?? {}) } as Record<string, unknown>;
    for (const key of Object.keys(model as unknown as Record<string, unknown>)) {
      if (!(key in target)) delete (model as unknown as Record<string, unknown>)[key];
    }
    Object.assign(model as unknown as Record<string, unknown>, target);
    errors.value = {};
  }

  return {
    clearError,
    errors,
    feedback,
    hasError,
    model,
    reset,
    status,
    validate,
    validateField,
  };
}
