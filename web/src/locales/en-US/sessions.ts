/** Audit logs (sign-in sessions). */
import type zhCN from '../zh-CN/sessions';

const enUS: typeof zhCN = {
  sessions: {
    actions: {
      revoke: 'Revoke',
    },
    columns: {
      loginApplication: 'Application',
      loginIp: 'IP address',
      loginMethod: 'Sign-in method',
      loginType: 'Sign-in type',
      loginVia: 'Source',
      userId: 'User ID',
    },
    confirm: {
      revoke: 'Revoke this session?',
    },
    list: {
      title: 'Sign-in logs',
    },
    message: {
      revokeSuccess: 'Session revoked',
    },
  },
};

export default enUS;
