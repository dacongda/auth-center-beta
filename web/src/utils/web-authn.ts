/**
 * WebAuthn（通行密钥）编解码工具。
 * 后端以 base64url 字符串传递 challenge / credentialId，浏览器 API 需要 ArrayBuffer。
 */

/** base64url 字符串 / 数组 / Uint8Array → ArrayBuffer */
export function coerceToArrayBuffer(thing: unknown, name: string): ArrayBuffer {
  let value: unknown = thing;

  if (typeof value === 'string') {
    const normalized = value.replaceAll('-', '+').replaceAll('_', '/');
    const binary = window.atob(normalized);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.codePointAt(i) ?? 0;
    }
    value = bytes;
  }

  if (Array.isArray(value)) {
    value = new Uint8Array(value as number[]);
  }

  if (value instanceof Uint8Array) {
    return value.buffer as ArrayBuffer;
  }

  if (value instanceof ArrayBuffer) {
    return value;
  }

  throw new TypeError(`could not coerce '${name}' to ArrayBuffer`);
}

/** ArrayBuffer / Uint8Array / 数组 → base64url 字符串 */
export function coerceToBase64Url(thing: unknown): string {
  let value: unknown = thing;

  if (Array.isArray(value)) {
    value = Uint8Array.from(value as number[]);
  }

  if (value instanceof ArrayBuffer) {
    value = new Uint8Array(value);
  }

  if (value instanceof Uint8Array) {
    let binary = '';
    for (const byte of value) {
      binary += String.fromCodePoint(byte);
    }
    value = window.btoa(binary);
  }

  if (typeof value !== 'string') {
    throw new TypeError('could not coerce to string');
  }

  // base64 → base64url，末尾的 = 可省
  return value.replaceAll('+', '-').replaceAll('/', '_').replace(/=*$/g, '');
}
