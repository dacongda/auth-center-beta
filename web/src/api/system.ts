import { http } from './client';

export interface DefaultLoginOrganizationOption {
  id: number;
  name: string;
  displayName: string;
  isBuiltIn: boolean;
  hasDefaultApplication: boolean;
  eligible: boolean;
}

export interface DefaultLoginOrganizationSetting {
  configuredGroupId: null | number;
  effectiveGroupId: null | number;
  effectiveGroupName: null | string;
  effectiveGroupDisplayName: null | string;
  fallbackToBuiltIn: boolean;
  userChoice: boolean;
  builtInHasDefaultApplication: boolean;
  options: DefaultLoginOrganizationOption[];
}

/** 裸访问 /auth/login 时使用的默认登录组织 */
export function getDefaultLoginOrganizationApi() {
  return http.get<DefaultLoginOrganizationSetting>('/system/settings/login-organization');
}

/** 保存默认登录组织；groupId 为 null 表示内置默认，userChoice 为 true 表示不预设组织、由用户选择 */
export function updateDefaultLoginOrganizationApi(groupId: null | number, userChoice = false) {
  return http.put<DefaultLoginOrganizationSetting>('/system/settings/login-organization',
    userChoice ? { groupId: null, userChoice: true } : { groupId });
}
