#!/usr/bin/env node
/**
 * i18n 静态校验：
 * 1. 用户可见位置不允许残留中文硬编码（.vue 模板文本/属性/表达式 + 脚本字符串；.ts 同理）；
 * 2. 所有字面量 t('xxx') / te('xxx') 的 key 必须在 zh-CN 与 en-US 同时存在；
 * 3. zh-CN 与 en-US 的 key 结构必须完全一致；
 * 4. 所有消息必须能通过 vue-i18n 消息编译器（拦截未转义的 @ / | / { }）。
 *
 * 用法：
 *   node scripts/check-i18n.mjs            # 汇总 + 失败明细（CI / 提交前）
 *   node scripts/check-i18n.mjs --list     # 逐条列出中文残留（改代码时用）
 *
 * 例外：注释、console.* 开发者日志、locale 词典本身、国家区号静态数据（自带中英文）。
 */
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { baseParse, NodeTypes } from '@vue/compiler-dom';
import { parse } from '@vue/compiler-sfc';
import { baseCompile } from '@intlify/message-compiler';
import ts from 'typescript';

const ROOT = fileURLToPath(new URL('../src/', import.meta.url));
const LOCALES_DIR = join(ROOT, 'locales');
const LIST = process.argv.includes('--list');
const CJK = /[\u3400-\u9fff]/;

/** 允许保留中文的文件（非界面文案） */
const SKIP_FILES = new Set([
  'components/country-code.ts', // 国家/地区静态数据，同时含 name_zh / name_en
  'utils/router.ts', // 仅 bootstrap 顺序错误时抛出的开发者提示
  'types/vue-cropper.d.ts', // 第三方 .d.ts 中的注释
]);

/** 模板里会被用户看到的属性（兼容 kebab-case 与 camelCase 写法） */
const USER_ATTRS = new Set([
  'alt',
  'aria-label',
  'ariaLabel',
  'cancel-text',
  'cancelText',
  'confirm-text',
  'confirmText',
  'content',
  'description',
  'empty-text',
  'emptyText',
  'feedback',
  'header',
  'hint',
  'label',
  'loading-text',
  'loadingText',
  'message',
  'negative-text',
  'negativeText',
  'ok-text',
  'okText',
  'placeholder',
  'positive-text',
  'positiveText',
  'subtitle',
  'text',
  'tip',
  'title',
  'tooltip',
]);

function lineOf(source, index) {
  let line = 1;
  for (let i = 0; i < index; i++) if (source[i] === '\n') line++;
  return line;
}

function collectFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectFiles(full));
    } else if (/\.(vue|ts)$/.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

/** 扫脚本字符串字面量（跳过注释、import 路径、console 日志） */
function scanScript(code, lineOffset, sourceForIgnore) {
  const out = [];
  let i = 0;
  const n = code.length;
  while (i < n) {
    const ch = code[i];
    const next = code[i + 1];
    if (ch === '/' && next === '/') {
      while (i < n && code[i] !== '\n') i++;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < n && !(code[i] === '*' && code[i + 1] === '/')) i++;
      i += 2;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      const quote = ch;
      let j = i + 1;
      let text = '';
      let hasInterpolation = false;
      while (j < n) {
        if (code[j] === '\\') {
          text += code[j + 1] ?? '';
          j += 2;
          continue;
        }
        if (code[j] === quote) break;
        if (quote === '`' && code[j] === '$' && code[j + 1] === '{') {
          hasInterpolation = true;
          let depth = 1;
          j += 2;
          let inner = '';
          while (j < n && depth > 0) {
            if (code[j] === '{') depth++;
            if (code[j] === '}') depth--;
            if (depth > 0) inner += code[j];
            j++;
          }
          if (CJK.test(inner) && !ignored(inner, lineOffset + lineOf(code, i), sourceForIgnore)) {
            out.push({
              kind: 'expression',
              line: lineOffset + lineOf(code, i),
              text: inner.trim().slice(0, 120),
            });
          }
          text += '${' + inner + '}';
          continue;
        }
        text += code[j];
        j++;
      }
      if (CJK.test(text)) {
        const line = lineOffset + lineOf(code, i);
        const before = code.slice(Math.max(0, i - 160), i);
        const isImport = /(?:^|\s)(?:import|export)[^;\n]*$/.test(before) && /^['"]\.\.?\//.test(text);
        const isConsole = /console\.(?:warn|error|info|debug|log)\s*\([^;]*$/.test(before);
        if (!isImport && !isConsole && !ignored(text, line, sourceForIgnore)) {
          out.push({ kind: hasInterpolation ? 'template' : 'string', line, text: text.trim().slice(0, 160) });
        }
      }
      i = j + 1;
      continue;
    }
    i++;
  }
  return out;
}

function ignored(text, line, source) {
  const lineText = source.split('\n')[line - 1] ?? '';
  return lineText.includes('i18n-ignore') || text.includes('i18n-ignore');
}

/** 模板 AST：文本节点、用户可见属性、指令表达式、插值表达式 */
function scanTemplate(ast, code, out) {
  const visit = (node) => {
    if (!node) return;
    if (node.type === NodeTypes.ELEMENT) {
      for (const prop of node.props ?? []) {
        if (
          prop.type === NodeTypes.ATTRIBUTE
          && prop.value
          && USER_ATTRS.has(prop.name)
          && CJK.test(prop.value.content)
        ) {
          out.push({
            kind: `attr:${prop.name}`,
            line: lineOf(code, prop.loc.start.offset),
            text: prop.value.content.trim().slice(0, 160),
          });
        }
        if (
          prop.type === NodeTypes.DIRECTIVE
          && prop.exp
          && prop.exp.type === NodeTypes.SIMPLE_EXPRESSION
          && CJK.test(prop.exp.content)
        ) {
          out.push({
            kind: `expr:${prop.arg?.content ?? 'directive'}`,
            line: lineOf(code, prop.loc.start.offset),
            text: prop.exp.content.trim().slice(0, 160),
          });
        }
      }
    }
    if (
      node.type === NodeTypes.INTERPOLATION
      && node.content?.type === NodeTypes.SIMPLE_EXPRESSION
      && CJK.test(node.content.content)
    ) {
      out.push({
        kind: 'interpolation',
        line: lineOf(code, node.loc.start.offset),
        text: node.content.content.trim().slice(0, 160),
      });
    }
    for (const child of node.children ?? []) {
      if (child.type === NodeTypes.IF) {
        for (const branch of child.branches) visit(branch);
      } else {
        visit(child);
      }
    }
  };
  visit(ast);
}

const problems = { files: [], keys: [], messages: [], parity: [], placeholders: [] };
const chineseByFile = [];

for (const full of collectFiles(ROOT)) {
  const rel = relative(ROOT, full).replace(/\\/g, '/');
  if (full.startsWith(LOCALES_DIR)) continue;
  if (SKIP_FILES.has(rel)) continue;

  const source = readFileSync(full, 'utf8');
  const findings = [];

  if (rel.endsWith('.vue')) {
    const { descriptor } = parse(source, { filename: rel });
    if (descriptor.template) {
      const ast = baseParse(descriptor.template.content, { sourceMap: false });
      const items = [];
      scanTemplate(ast, descriptor.template.content, items);
      const offset = lineOf(source, descriptor.template.loc.start.offset) - 1;
      for (const item of items) findings.push({ ...item, line: item.line + offset });
    }
    if (descriptor.scriptSetup) {
      const offset = lineOf(source, descriptor.scriptSetup.loc.start.offset) - 1;
      findings.push(...scanScript(descriptor.scriptSetup.content, offset, source));
    }
    if (descriptor.script) {
      const offset = lineOf(source, descriptor.script.loc.start.offset) - 1;
      findings.push(...scanScript(descriptor.script.content, offset, source));
    }
  } else {
    findings.push(...scanScript(source, 0, source));
  }

  findings.sort((a, b) => a.line - b.line);
  if (findings.length > 0) {
    chineseByFile.push({ file: rel, items: findings });
  }
}

/* ------------------------------ 词条检查 ------------------------------ */
/** 最小 TS 加载器：transpile 成 CJS 后执行，用于读取词典模块（不依赖构建工具） */
const moduleCache = new Map();

function loadTsModule(file) {
  const abs = resolve(file);
  if (moduleCache.has(abs)) return moduleCache.get(abs).exports;
  const source = readFileSync(abs, 'utf8');
  const { outputText } = ts.transpileModule(source, {
    compilerOptions: {
      esModuleInterop: true,
      isolatedModules: true,
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
    },
    fileName: abs,
  });
  const module = { exports: {} };
  moduleCache.set(abs, module);
  const requireFn = (specifier) => {
    if (!specifier.startsWith('.')) {
      throw new Error(`词条模块不应引用外部依赖: ${specifier} (${abs})`);
    }
    const base = resolve(dirname(abs), specifier);
    const candidates = [base, `${base}.ts`, `${base}/index.ts`];
    let lastError;
    for (const candidate of candidates) {
      try {
        return loadTsModule(candidate);
      } catch (error) {
        lastError = error;
      }
    }
    throw lastError;
  };
  // eslint-disable-next-line no-new-func
  new Function('exports', 'require', 'module', '__dirname', '__filename', outputText)(
    module.exports,
    requireFn,
    module,
    dirname(abs),
    abs,
  );
  return module.exports;
}

const zhCN = loadTsModule(join(LOCALES_DIR, 'zh-CN/index.ts')).default;
const enUS = loadTsModule(join(LOCALES_DIR, 'en-US/index.ts')).default;

function flatten(tree, prefix = '', out = new Map()) {
  for (const [key, value] of Object.entries(tree)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (value && typeof value === 'object') flatten(value, path, out);
    else out.set(path, value);
  }
  return out;
}

const zhFlat = flatten(zhCN);
const enFlat = flatten(enUS);

// 词条结构一致性
for (const key of zhFlat.keys()) {
  if (!enFlat.has(key)) problems.parity.push(`en-US 缺少: ${key}`);
}
for (const key of enFlat.keys()) {
  if (!zhFlat.has(key)) problems.parity.push(`zh-CN 缺少: ${key}`);
}

// 插值占位符一致性（中英同名 key 必须使用同一组 {name}）
const placeholdersOf = (text) =>
  [...new Set([...String(text).matchAll(/\{([\w.-]+)\}/g)].map((match) => match[1]))].sort();

for (const [key, zhValue] of zhFlat) {
  const enValue = enFlat.get(key);
  if (typeof zhValue !== 'string' || typeof enValue !== 'string') continue;
  const zhParams = placeholdersOf(zhValue).join(',');
  const enParams = placeholdersOf(enValue).join(',');
  if (zhParams !== enParams) {
    problems.placeholders.push(
      `${key}: zh-CN {${zhParams}} ≠ en-US {${enParams}}`,
    );
  }
}

// 消息语法（拦截未转义的 @ / { } 以及写坏的 linked message）
for (const [key, value] of [...zhFlat, ...enFlat]) {
  if (typeof value !== 'string') continue;
  const errors = [];
  baseCompile(value, { onError: (error) => errors.push(error.message) });
  if (errors.length > 0) {
    problems.messages.push(`${key}: ${errors.join('; ')}`);
  }
}

// 字面量 key 引用
const KEY_CALL = /\b(?:t|te)\(\s*(['"])([^'"]+)\1/g;
const knownNamespaces = new Set(Object.keys(zhCN));
for (const full of collectFiles(ROOT)) {
  const rel = relative(ROOT, full).replace(/\\/g, '/');
  if (full.startsWith(LOCALES_DIR)) continue;
  const source = readFileSync(full, 'utf8');
  const withoutComments = source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/<!--[\s\S]*?-->/g, '');
  let match;
  while ((match = KEY_CALL.exec(withoutComments))) {
    const key = match[2];
    if (!key.includes('.')) continue;
    const namespace = key.split('.')[0];
    if (!knownNamespaces.has(namespace)) continue;
    if (!zhFlat.has(key) || !enFlat.has(key)) {
      problems.keys.push(`${rel}: ${key}${!zhFlat.has(key) ? ' (zh-CN 缺失)' : ''}${!enFlat.has(key) ? ' (en-US 缺失)' : ''}`);
    }
  }
}

/* ------------------------------ 输出 ------------------------------ */
const chineseCount = chineseByFile.reduce((sum, file) => sum + file.items.length, 0);

console.log(`\n[i18n] 中文硬编码：${chineseCount} 处 / ${chineseByFile.length} 个文件`);
console.log(`[i18n] 词条：zh-CN ${zhFlat.size} 条，en-US ${enFlat.size} 条`);
console.log(`[i18n] 缺失/多余词条：${problems.parity.length}`);
console.log(`[i18n] 插值占位符不一致：${problems.placeholders.length}`);
console.log(`[i18n] 缺失 key 引用：${problems.keys.length}`);
console.log(`[i18n] 消息语法错误：${problems.messages.length}\n`);

if (LIST && chineseCount > 0) {
  for (const { file, items } of chineseByFile) {
    console.log(`\n${file}  (${items.length})`);
    for (const item of items) {
      console.log(`  ${String(item.line).padStart(5)}  [${item.kind}] ${item.text}`);
    }
  }
}

for (const line of problems.parity) console.log(`  [parity] ${line}`);
for (const line of problems.placeholders) console.log(`  [placeholder] ${line}`);
for (const line of problems.keys) console.log(`  [key] ${line}`);
for (const line of problems.messages) console.log(`  [message] ${line}`);

const failed
  = chineseCount > 0
  || problems.parity.length > 0
  || problems.placeholders.length > 0
  || problems.keys.length > 0
  || problems.messages.length > 0;

if (failed) {
  console.log('\n[i18n] 校验未通过（加 --list 查看中文残留明细）\n');
  process.exit(1);
}
console.log('[i18n] 校验通过\n');
