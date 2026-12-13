/**
 * 以 form POST 方式跳转：SAML 的 HTTP-POST 绑定、OAuth2 的 form_post 响应模式
 * 都要求浏览器自动提交表单，不能走 fetch。
 */
export function createPostFormAndSubmit(
  params: URLSearchParams,
  action: string,
  target = '_self',
): void {
  const form = document.createElement('form');
  form.method = 'POST';
  form.action = action;
  form.target = target;
  form.style.display = 'none';

  params.forEach((value, key) => {
    const input = document.createElement('input');
    input.type = 'hidden';
    input.name = key;
    input.value = value;
    form.append(input);
  });

  document.body.append(form);
  form.submit();
  form.remove();
}
