/**
 * 极简颜色工具：只服务主题色推导（主色 → hover / pressed 变体）。
 * 后端下发的品牌色形如 `hsl(212 100% 45%)` 或 `hsl(212, 100%, 45%)`，也兼容 hex。
 */

import { rgba } from 'seemly';

export interface Hsl {
  h: number;
  s: number;
  l: number;
}

const HSL_RE = /^hsla?\(\s*(-?[\d.]+)(?:deg)?[\s,]+([\d.]+)%[\s,]+([\d.]+)%/i;
const RGB_RE = /^rgba?\(\s*([\d.]+)[\s,]+([\d.]+)[\s,]+([\d.]+)/i;
const HEX_RE = /^#?([\da-f]{3,8})$/i;

function rgbToHsl(r: number, g: number, b: number): Hsl {
  const rn = r / 255;
  const gn = g / 255;
  const bn = b / 255;
  const max = Math.max(rn, gn, bn);
  const min = Math.min(rn, gn, bn);
  const l = (max + min) / 2;
  if (max === min) return { h: 0, l: l * 100, s: 0 };

  const d = max - min;
  const s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
  let h: number;
  if (max === rn) h = ((gn - bn) / d + (gn < bn ? 6 : 0)) * 60;
  else if (max === gn) h = ((bn - rn) / d + 2) * 60;
  else h = ((rn - gn) / d + 4) * 60;

  return { h, l: l * 100, s: s * 100 };
}

function hexToHsl(hex: string): Hsl | null {
  const match = HEX_RE.exec(hex.trim());
  if (!match?.[1]) return null;
  let value = match[1];
  if (value.length === 3) {
    value = value
      .split('')
      .map((c) => c + c)
      .join('');
  }
  if (value.length !== 6) return null;
  const r = Number.parseInt(value.slice(0, 2), 16);
  const g = Number.parseInt(value.slice(2, 4), 16);
  const b = Number.parseInt(value.slice(4, 6), 16);
  return rgbToHsl(r, g, b);
}

/** 解析任意常见颜色写法为 HSL；无法解析时返回 null */
export function parseColor(input?: null | string): Hsl | null {
  if (!input) return null;
  const value = input.trim();
  const hsl = HSL_RE.exec(value);
  if (hsl) {
    return {
      h: Number(hsl[1]),
      l: Number(hsl[3]),
      s: Number(hsl[2]),
    };
  }
  const rgb = RGB_RE.exec(value);
  if (rgb) {
    return rgbToHsl(Number(rgb[1]), Number(rgb[2]), Number(rgb[3]));
  }
  return hexToHsl(value);
}

function clamp(value: number, min: number, max: number) {
  return Math.min(max, Math.max(min, value));
}

/** 输出 Naive UI 可识别的 hsl 字符串 */
export function toHslString({ h, l, s }: Hsl): string {
  return `hsl(${Math.round(h)}, ${clamp(s, 0, 100).toFixed(1)}%, ${clamp(l, 0, 100).toFixed(1)}%)`;
}

/** 提亮：l 增加 percent 个百分比 */
export function lighten(color: string, percent: number): string {
  const hsl = parseColor(color);
  if (!hsl) return color;
  return toHslString({ ...hsl, l: hsl.l + percent });
}

/** 压暗：l 减少 percent 个百分比 */
export function darken(color: string, percent: number): string {
  return lighten(color, -percent);
}

/**
 * 归一化颜色写法。
 *
 * Naive UI 的 seemly 只接受**逗号分隔**的 hsl/hsla，`hsl(212 100% 45%)` 会直接抛
 * `[seemly/rgba]: Invalid color value` 并中断渲染。后端下发的品牌色可能是空格写法，
 * 因此在使用前统一补齐逗号；其它写法（hex / rgb / 带 alpha）原样返回。
 */
export function normalizeCssColor(input: string): string {
  const value = input.trim();
  const match = /^hsla?\(\s*([\d.]+)(?:deg)?\s+([\d.]+)%\s+([\d.]+)%\s*(?:\/\s*([\d.]+%?))?\s*\)$/i.exec(
    value,
  );
  if (!match) return value;

  const [, hue, saturation, lightness, alpha] = match;
  return alpha
    ? `hsla(${hue}, ${saturation}%, ${lightness}%, ${alpha})`
    : `hsl(${hue}, ${saturation}%, ${lightness}%)`;
}

/** 和 Naive UI 使用同一个解析器，避免只匹配到颜色前缀时把无效值传给组件。 */
export function themeColor(input: unknown): string | null {
  if (typeof input !== 'string' || !input.trim()) return null;
  const normalized = normalizeCssColor(input).toLowerCase();
  try {
    return rgba(normalized).every(Number.isFinite) ? normalized : null;
  } catch {
    return null;
  }
}
