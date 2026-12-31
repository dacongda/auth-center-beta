/** Audit logs (sign-in sessions). */
import type zhCN from '../zh-CN/sessions';

const enUS: typeof zhCN = {
  operations: {
    account: 'Account ID',
    anonymous: 'Unidentified account',
    ipAddress: 'Source IP',
    method: 'Method',
    occurredAt: 'Time',
    operation: 'Operation',
    outcome: 'Result',
    searchPlaceholder: 'Exact account ID',
    statusCode: 'HTTP status',
    targetId: 'Target ID',
    traceId: 'Trace ID',
    names: {
      Application: {
        Add: 'Create application',
        Delete: 'Delete application',
        Update: 'Update application',
      },
      Auth: {
        Bind: 'Link external account',
        ChangeInitialPassword: 'Change initial password',
        Login: 'Sign in',
        Logout: 'Sign out',
        Register: 'Register account',
        ResetPassword: 'Reset password',
        RevokeSession: 'Revoke session',
        SendForgetPasswordLink: 'Send password reset link',
        SendVerificationCode: 'Send verification code',
        VerifyUser: 'Verify identity',
      },
      Cert: {
        Add: 'Create certificate',
        Delete: 'Delete certificate',
        Update: 'Update certificate',
      },
      Fido2: {
        CreateAssertion: 'Verify passkey',
        CreateCredential: 'Add passkey',
        DeleteCred: 'Delete passkey',
        UpdateCredName: 'Rename passkey',
      },
      Group: {
        Delete: 'Delete group',
        Post: 'Create group',
        Put: 'Update group',
        RefreshChain: 'Refresh group hierarchy',
      },
      Mfa: {
        DisableMfaVerify: 'Disable MFA',
        EnableMfaSetup: 'Set up MFA',
        EnableMfaVerify: 'Enable MFA',
        SetPreferredMfa: 'Change preferred MFA',
      },
      Payment: {
        Add: 'Create payment provider',
        AddProduct: 'Create product',
        Delete: 'Delete payment provider',
        DeleteProduct: 'Delete product',
        Edit: 'Update payment provider',
        EditProduct: 'Update product',
      },
      Provider: {
        Add: 'Create provider',
        Delete: 'Delete provider',
        TestCaptcha: 'Test CAPTCHA',
        TestSendEmail: 'Test email delivery',
        TestSendSMS: 'Test SMS delivery',
        Upadte: 'Update provider',
      },
      SshKeys: {
        Import: 'Import SSH key',
        Remove: 'Delete SSH key',
        Rename: 'Rename SSH key',
      },
      SystemFeatures: {
        Update: 'Change feature switch',
      },
      SystemSettings: {
        UpdateLoginOrganization: 'Update default sign-in organization',
      },
      User: {
        Add: 'Create user',
        Delete: 'Delete user',
        ImportUser: 'Import users',
        ResetPassword: 'Admin password reset',
        UnBindThirdPart: 'Unlink external account',
        Update: 'Update user',
        UpdateAvatar: 'Update avatar',
        UpdateEmail: 'Update email',
        UpdatePassword: 'Change password',
        UpdatePhone: 'Update phone number',
        UpdateSafeInfo: 'Update security settings',
      },
      VirtualGroup: {
        Add: 'Create virtual group',
        Delete: 'Delete virtual group',
        Update: 'Update virtual group',
      },
    },
    results: {
      failure: 'Failed',
      mfaRequired: 'MFA required',
      passwordChangeRequired: 'Password change required',
      success: 'Succeeded',
    },
  },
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
