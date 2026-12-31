import type { Provider } from '@/types/models';
import type { ProviderField } from './provider-data';

import { z } from 'zod';

import { configNames, providerTypes } from './provider-data';

const fieldSchema = z.object({
  name: z.enum([...configNames, 'name', 'displayName', 'faviconUrl']),
  label: z.string().trim().min(1).optional(),
  placeholder: z.string().optional(),
  required: z.boolean().optional(),
  type: z.enum(['text', 'textarea', 'password', 'number', 'switch', 'select']).optional(),
  options: z.array(z.string().min(1)).nonempty().optional(),
  default: z.union([z.string(), z.number().int(), z.boolean()]).optional(),
}).strict();

// 固定配置也必须逐项校验，不能把任意 JSON 合并进提供商记录。
const fixedSchema = z.object({
  name: z.string(), displayName: z.string(), faviconUrl: z.string(), clientId: z.string(),
  configureUrl: z.string(), authEndpoint: z.string(), tokenEndpoint: z.string(),
  userInfoEndpoint: z.string(), jwksEndpoint: z.string(), scopes: z.string(), tokenType: z.string(),
  subject: z.string(), body: z.string(), linkBody: z.string(), enableSSL: z.boolean(),
  port: z.number().int().min(1).max(65535), certId: z.number().int().min(1).max(2147483647),
  regionId: z.string(), sceneId: z.string(), domain: z.string(),
  userInfoMap: z.object({
    id: z.string(), name: z.string(), preferredName: z.string(), email: z.string(), phone: z.string(),
  }).partial().strict(),
}).partial().strict();

const templateSchema = z.object({
  type: z.string(),
  subType: z.string(),
  fields: z.array(fieldSchema),
  fixed: fixedSchema.default({}),
}).strict();

export type ProviderTemplate = z.infer<typeof templateSchema>;

export function parseProviderTemplate(text: string) {
  const template = templateSchema.parse(JSON.parse(text));
  const { type, subType, fields, fixed } = template;
  if (!Object.hasOwn(providerTypes, type) || !providerTypes[type].includes(subType) ||
      (!fields.length && !Object.keys(fixed).length) ||
      new Set(fields.map(field => field.name)).size !== fields.length ||
      fields.some(field => Object.hasOwn(fixed, field.name)) ||
      (type === 'Captcha' && fixed.port !== undefined && fixed.port > 10) ||
      (subType === 'OIDC' && fixed.tokenType !== undefined && !['code', 'id_token'].includes(fixed.tokenType)) ||
      (subType === 'S3' && fixed.authEndpoint !== undefined && !['Path', 'Virtual-Host'].includes(fixed.authEndpoint))) {
    throw new Error();
  }

  for (const { name, type: input, default: value, options } of fields) {
    if (name === 'clientSecret') {
      if ((input && input !== 'password') || value !== undefined) throw new Error(name);
    } else if (name === 'userInfoMap') {
      if (input || value !== undefined) throw new Error(name);
    } else if (name === 'port' || name === 'certId') {
      const max = name === 'certId' ? 2147483647 : type === 'Captcha' ? 10 : 65535;
      if ((input && input !== 'number') || (value !== undefined &&
          (typeof value !== 'number' || value < 1 || value > max))) throw new Error(name);
    } else if (name === 'enableSSL') {
      if ((input && input !== 'switch') || (value !== undefined && typeof value !== 'boolean')) throw new Error(name);
    } else {
      if (input === 'number' || input === 'switch' || input === 'password' ||
          (value !== undefined && typeof value !== 'string')) throw new Error(name);
      if (input === 'select' && !options) throw new Error(name);
      if (options && ((input && input !== 'select') || (value !== undefined && !options.includes(value)))) throw new Error(name);
      if (subType === 'OIDC' && name === 'tokenType' && value && !['code', 'id_token'].includes(value)) throw new Error(name);
    }
    if (options && ['port', 'certId', 'userInfoMap', 'clientSecret', 'enableSSL'].includes(name)) throw new Error(name);
  }
  return template;
}

/** 只修改独立草稿；取消时无需回滚编辑页。 */
export function prepareTemplate(form: Provider, current: ProviderField[], template: ProviderTemplate) {
  const fields = template.fields.map(field => {
    const preset = current.find(item => item.name === field.name);
    const value = form[field.name];
    if (field.default !== undefined && (value == null || value === '' || (!form.id && value === preset?.default))) {
      Object.assign(form, { [field.name]: field.default });
    }
    if (field.name === 'userInfoMap') form.userInfoMap ??= {};
    if (field.name === 'enableSSL') form.enableSSL ??= false;
    return { ...preset, ...field };
  });
  return { form, fields, fixed: template.fixed };
}
