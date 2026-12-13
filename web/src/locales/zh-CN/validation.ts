/**
 * 表单校验文案。
 * - 各页面自定义的校验提示放在对应业务域模块里（例如 users.form.nameRequired）；
 * - 这里的 key 同时被 zod 全局 errorMap 使用，兜住未自定义的默认提示。
 */
export default {
  validation: {
    captchaUnavailable: '验证码加载失败，请重试',
    codeSendFailed: '验证码发送失败，请重试',
    email: '邮箱格式不正确',
    integer: '请输入整数',
    invalidFormat: '格式不正确',
    invalidOption: '选项不合法',
    invalidType: '类型不正确',
    invalidUrl: '链接格式不正确',
    max: '不能大于 {max}',
    min: '不能小于 {min}',
    passwordMaxBytes: '密码不能超过 72 个 UTF-8 字节',
    passwordStrength: '密码强度：{score}/5',
    required: '此项为必填项',
    tooLong: '最多 {max} 个字符',
    tooShort: '至少 {min} 个字符',
  },
};
