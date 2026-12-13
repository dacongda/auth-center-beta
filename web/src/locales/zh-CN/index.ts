import account from './account';
import applications from './applications';
import app from './app';
import auth from './auth';
import certs from './certs';
import dashboard from './dashboard';
import feedback from './feedback';
import loginConfig from './login-config';
import nav from './nav';
import sessions from './sessions';
import users from './users';
import validation from './validation';

/**
 * 中文消息树（唯一事实来源）。
 * 各业务域一个模块，`en-US` 的同名模块以 `typeof 中文模块` 约束键完全一致。
 */
const zhCN = {
  ...app,
  ...nav,
  ...feedback,
  ...validation,
  ...auth,
  ...dashboard,
  ...account,
  ...users,
  ...applications,
  ...certs,
  ...sessions,
  ...loginConfig,
};

export type MessageSchema = typeof zhCN;

export default zhCN;
