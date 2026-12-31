# HuiPass 前端（web）

AuthCenter（HuiPass）的管理端前端。**单包、零外部前端仓库依赖**：不再引用 `ui/`（vben-admin fork 子模块）中的任何 `@vben/*` 包，也不需要 turbo / changeset / eslint 全家桶。

以 `ui/apps/web-naive` 为骨架重新设计：保留业务功能与页面结构，去掉框架层抽象（vben-form schema 引擎、vxe-table、组件适配器、动态菜单注入、偏好设置抽屉等）。

## 技术栈

| 项 | 选择 |
| --- | --- |
| 构建 | Vite 8 + pnpm 10（单包，非 workspace） |
| 框架 | Vue 3.5 `<script setup>` + TypeScript strict |
| 组件库 | **Naive UI**（唯一 UI 组件库；头像裁剪另用 `vue-cropper`） |
| 路由 | vue-router 5，history 模式，静态路由表 + `meta.authority` 角色过滤 |
| 状态 | Pinia（setup store 写法，手工 localStorage 持久化） |
| 请求 | axios（统一拦截 `{code,data,message}` 外壳与 401） |
| 校验 | zod（`useZodForm` 桥接到 `NFormItem` 的 validation-status/feedback） |
| 国际化 | vue-i18n（**全量**：框架层 + 业务页面，zh-CN / en-US 双语词典按域拆分） |
| 样式 | SCSS + CSS 变量（无 Tailwind / UnoCSS） |
| 图标 | 内置内联 SVG 集合（离线）；未命中时回退 `@iconify/vue` |
| 时间 | dayjs |

安装依赖请使用 **pnpm 10**（`package.json` 已声明 `packageManager`）：

```bash
cd web
pnpm install --frozen-lockfile
pnpm dev        # http://localhost:5889
pnpm typecheck  # vue-tsc --noEmit
pnpm build      # typecheck + vite build → web/dist
pnpm i18n:check # 校验中文硬编码残留 / 词典 key 覆盖 / 中英词典一致性 / 消息语法
pnpm test:flows # 在上述生产构建上运行浏览器交互回归测试
```

`test:flows` 使用 `playwright-core`，不自动下载浏览器。可将 `CHROMIUM_PATH` 设为本机 Chromium/Chrome 的可执行文件路径，或预先运行 `pnpm exec playwright-core install chromium`。默认读取 `dist`，也可用 `WEB_DIST` 指定构建目录。测试在独立浏览器上下文中拦截页面、接口、验证码脚本和外部跳转，使用模拟数据，不需要运行后端或提供账号。

### 环境注意事项（重要）

- **必须用 pnpm 10**。pnpm 12 在本仓库路径下安装时会因 Rust 线程栈溢出崩溃，且会尝试迁移旧布局。
  若本机全局 pnpm 版本不符：`npx pnpm@10.33.4 install`。
- `.npmrc` 里显式设置了 `node-linker=hoisted`（npm 风格的扁平 node_modules）。原因见该文件注释：
  在 Windows + Node 24 下，pnpm 默认的 `.pnpm` 软链布局会让 Node 从链接路径解析依赖，导致
  Vite 8 找不到 `rolldown`/`picomatch`，以及 `@vue/compiler-sfc` 误用 `magic-string` v1
  而报 `MagicString is not a constructor`。**不要**把该行删掉。
- **新增依赖后记得同步锁文件**：Docker 和 GitHub Actions 均使用冻结锁文件安装。修改依赖后，请在 `web/` 下用 pnpm 10 更新并一并提交 `package.json` 与 `pnpm-lock.yaml`。

## 与后端对接

- 接口基础地址：`VITE_API_BASE_URL`，默认 `/api`；独立域名部署时改成绝对地址即可（需后端开启 CORS）。
- 开发期由 Vite 代理转发：`/api`、`/cas`、`/.well-known` → `VITE_PROXY_TARGET`（默认 `http://localhost:5195`）。
- 后端响应统一为 `{ code, data, message }`，`code === 0` 为成功；`lib` 层直接返回 `data`。
- 登录态：`Authorization: <accessToken>`（不带 Bearer 前缀），token 存 localStorage（key 带 `VITE_APP_NAMESPACE` 前缀）。
- 后端**没有** refresh token 接口，因此不做静默续期：401 → 清空登录态并跳登录页（带 `redirect`）。
- 菜单由静态路由表推导，路由守卫逐层检查 `meta.authority`。`/api/user/info` 下发平台管理员 `admin` + `platform-admin`、组织管理员 `admin` + `managementGroupId` 或普通用户 `user`。后端独立校验资源范围，个人和群组业务角色不参与管理授权。

部署：本工程独立构建，**不修改** AuthCenter 的 `build.sh` / `Dockerfile` / `wwwroot`。产物 `web/dist` 由静态服务器托管，并把未知路径回退到 `index.html`（history 模式）。

## 目录结构

```
web/
├── docs/
│   └── login-config.md     # 登录页配置契约（给后端对接用）
├── public/
│   └── login-config.json   # 可部署时原地修改的登录页配置（= 默认值）
├── src/
│   ├── api/                # axios 客户端 + 按业务域拆分的接口函数
│   │   ├── client.ts       # 拦截器、ApiError、http 快捷方法
│   │   └── {auth,user,group,application,cert,provider,logging,mfa,web-authn,captcha}.ts
│   ├── login-config/       # ★ 登录页配置契约（types/schema/defaults/store/adapter/fields）
│   ├── components/         # 跨页面复用组件
│   │   ├── auth/AuthShell.vue   # 登录页外壳：分栏/背景/品牌区/面板/页脚/挂件（配置驱动）
│   │   ├── config/ConfigFieldControl.vue  # 配置器字段控件（按描述渲染）
│   │   ├── AppIcon.vue     # 图标（内置 SVG + iconify 回退）
│   │   ├── AppPage.vue     # 页面壳：标题/描述/extra/内容区
│   │   ├── AppTable.vue    # 列表壳：标题/工具栏/NDataTable
│   │   ├── Captcha.vue     # 多形态验证码（图形/阿里云/Turnstile/hCaptcha/reCAPTCHA/腾讯）
│   │   ├── PhoneInput.vue  # 国家区号 + 手机号
│   │   ├── SendCode.vue    # 验证码输入 + 发送倒计时
│   │   ├── ToastBridge.vue # 把 message 实例注入全局 toast
│   │   ├── TopProgress.vue # 路由切换进度条
│   │   └── VerifyUserPanel.vue  # 敏感操作二次校验（密码/通行密钥）
│   ├── composables/
│   │   ├── use-menu.ts     # 角色过滤后的菜单 + 选中项推导
│   │   ├── use-progress.ts # 顶部进度条状态
│   │   ├── use-table.ts    # 分页 + 远程排序 + loading
│   │   └── use-zod-form.ts # zod ↔ NFormItem 校验桥
│   ├── layouts/            # BasicLayout（sidebar-nav / header-nav）、AuthLayout
│   ├── locales/            # 中英文词典（按业务域拆分：app/nav/auth/dashboard/account/users/...）
│   ├── router/             # 静态路由表、菜单推导、守卫
│   ├── stores/             # access / user / auth / preferences
│   ├── styles/             # variables.scss、utilities.scss、global.scss
│   ├── types/              # api / models / router / user
│   ├── utils/              # 颜色、时间、storage、toast、主题、WebAuthn、form-post…
│   ├── views/              # 页面
│   │   ├── _core/          # 认证、兜底
│   │   ├── account/        # 账户中心
│   │   ├── auth-safe/      # （已并入应用编辑页「主题与个性化」）
│   │   ├── dashboard/      # 工作台
│   │   ├── managements/    # 用户/群组/应用/证书/身份提供者
│   │   └── auditing-logging/
│   ├── app.vue             # NConfigProvider（主题/语言）+ 各类 Provider
│   └── main.ts             # 启动：pinia → 偏好 → 登录页配置 → i18n → router → mount
├── env.d.ts
├── index.html
├── vite.config.ts
└── package.json
```

## 登录页可配置设计

登录模块是**配置驱动**的：一份 JSON 描述登录页的布局、背景、品牌、主题、表单、登录方式、
第三方按钮、链接、页脚、挂件与自定义 CSS；文案仍走 i18n（配置不含文案）。

**逐应用**：每份配置以应用 `clientId`（回退 `id`）为键，互不影响。

```
已保存完整外观：应用 loginFormSetting.appearanceJson → 配置器预览草稿
尚未保存：默认值 → 旧浏览器扩展 → 旧应用字段（loginFormSetting/theme/logo）
        → 运行时 JSON 中 applications[clientId] → 配置器预览草稿
```

- 运行时配置文件是**按应用索引的文档**：`{ "version": 2, "applications": { "<clientId>": {…} } }`。
- 显式配置优先于应用旧字段（否则库里必然存在的主题色会让 JSON 永不生效）。
- 启动时拉取一次文档，失败即静默回退默认值；合并后经 zod 校验，**非法字段按分组回退**。
- 可视化配置：**应用管理 → 应用 → 编辑 → 「主题与个性化」**（admin）——左分组表单、右真实组件实时预览，
  支持 JSON 导入导出。提交后完整外观与兼容字段一起写入应用，其他浏览器重新加载登录页即可看到。旧应用首次保存前请检查预览，确认是否需要沿用本机历史配置。
  预览可在「登录页 / 注册页」间切换，宽高都可调（宽度预设 手机/平板/笔记本/宽屏，高度 360–1400px）。
- 配置存储、字段表与接口契约见 [docs/login-config.md](docs/login-config.md)。

扩展一个可配置样式项的三步：`types.ts` 加字段 → `defaults.ts` 给默认值（`schema.ts` 会因
编译期一致性断言而强制同步）→ `fields.ts` 加一行描述（配置器自动出现该控件）。
需要作用于渲染时，再到 `to-css-vars.ts` 映射成 `--login-*` 变量并在 SCSS 里引用。

## 编码约定

### 视图

- 一律 `<script lang="ts" setup>`；需要 render 函数（表格列、自定义单元格）时用 `lang="tsx"`（已启用 `@vitejs/plugin-vue-jsx`）。
- 页面外壳统一用 `AppPage`：`<AppPage title="用户列表" auto-content-height>`，右下操作放 `#extra`。
- 列表统一用 `AppTable` + `useTable`：

```vue
<script lang="ts" setup>
const { data, loading, pagination, reload, handleSorter } = useTable<User>({
  fetcher: (query) => getUserListApi(query),
  extra: () => ({ parentChain: currentChain.value }),
});
const columns: DataTableColumns<User> = [
  { key: 'name', title: '用户名' },
  { key: 'actions', title: '操作', width: 120, render: (row) => h(NButton, {...}, () => '编辑') },
];
</script>

<template>
  <AppTable :columns="columns" :data="data" :loading="loading" :pagination="pagination"
            title="数据列表" @update:sorter="handleSorter">
    <template #toolbar><NButton type="primary" @click="goAdd">添加</NButton></template>
  </AppTable>
</template>
```

- 表格列不要再用 vxe 的 `slots`/`proxyConfig`：分页、排序、loading 由 `useTable` 负责，列用 `DataTableColumns<T>` 的 `render`。
- 表单：直接用 `NForm` + `NFormItem`；需要校验时用 `useZodForm`（`status()` / `feedback()` 绑定到 `NFormItem`）。
- 提示：视图内用 `useMessage()` / `useDialog()`；store、拦截器等组件外场景用 `@/utils/toast` 的 `toast.*`。
- 跳转用 `useRouter()`；跨层（store 内）用 `@/utils/router` 的 `getRouter()`。
- 别名：`@/` 指向 `src/`（不要用 vben 的 `#/`）。
- 类型：领域模型在 `src/types/models.ts`；接口返回值请显式标注，禁止 `@ts-ignore`。

### 国际化

- **所有用户可见文案都走 `t('xxx')`**（页面正文、表格列名、表单标签、提示、校验信息、兜底页），不再保留中文硬编码。
- 词典按业务域拆在 `src/locales/{zh-CN,en-US}/`：`app.ts`（app/common/ui）、`nav.ts`（menu/page/fallback）、`feedback.ts`（请求层错误）、`validation.ts`（表单默认校验）、`auth.ts`、`dashboard.ts`、`account.ts`、`users.ts`、`applications.ts`、`certs.ts`、`sessions.ts`、`login-config.ts`。
- `zh-CN` 是唯一事实来源：`en-US` 的同名模块用 `typeof 中文模块` 约束，**键多一个少一个都会让 `pnpm typecheck` 失败**。
- 组件里 `import { t } from '@/locales'`（本工程未开启全局 `$t` 注入）；模板可直接用 `t('key')`，切换语言会触发重渲染。
- setup 中一次性求值、且含译文的数组/对象（表格列、下拉选项、快捷入口等）必须放进 `computed`，否则切语言不刷新。
- 数据文件（`*-data.ts`）的工厂函数接收 `t: Translate` 参数；调用方用 `computed(() => getXxxColumns({ t, ... }))`。
- 动态值用命名插值（`t('common.totalItems', { count })`），不要字符串拼接；消息语法里 `@`、`|`、`{}` 需按 vue-i18n 规则转义。
- 表单校验：`useZodForm(() => z.object({...}), initial)` 传工厂函数，提示在每次校验时按当前语言生成；zod 内置默认提示已由 `src/utils/zod.ts` 统一接管。
- 路由 `meta.title` 存的是 **i18n key**，菜单/面包屑/标题渲染时再翻译。
- 默认值性质的长文本（如身份提供者的默认邮件模板）属于提交给后端的**数据**而不是界面文案，不进词典；确需豁免时在所在行加 `/* i18n-ignore 原因 */`，校验脚本会跳过该条（不要用它绕过界面文案）。
- 提交前跑 `pnpm i18n:check`：会拦截中文硬编码残留、缺失的 key、中英词典不一致、插值占位符不一致与消息语法错误。

### 样式

- 组件内 `<style lang="scss" scoped>`；跨组件语义色只用 CSS 变量：`--app-bg`、`--app-card-bg`、`--app-border`、`--app-text`、`--app-text-muted`、`--app-hover-bg`、`--app-danger`。
- `src/styles/utilities.scss` 提供少量工具类（`flex`、`items-center`、`m-2`、`p-4`、`w-full`、`truncate`…），刻度 1 = 4px，够用即可，不要扩展成 CSS 框架。
- 主题色与圆角来自 Naive UI `themeOverrides`（由登录应用的品牌配置驱动），不要在业务样式里写死主色。

### Naive UI 用法

- 按需从 `naive-ui` 具名导入（`import { NButton } from 'naive-ui'`），不要全局注册。
- Provider 已就位：`NConfigProvider`（主题/语言/日期语言）、`NMessageProvider`、`NNotificationProvider`、`NDialogProvider`。
- 图标用 `AppIcon`（`<AppIcon icon="users" />`），内置集合见 `src/components/icons.ts`。
- 头像裁剪用 `vue-cropper`：必须写 `import { VueCropper } from 'vue-cropper/dist/vue-cropper.es.js'`
  （显式走包内 ESM 产物），类型由 `src/types/vue-cropper.d.ts` 的环境声明提供。改成裸 `vue-cropper`
  导入会被它自带的 `typings` 带进 `lib/index.ts → lib/vue-cropper.vue`，在 `moduleResolution: bundler`
  下报 TS7016。

## 功能与页面

用户操作、管理和接入步骤见[系统使用指南](../docs/system-guide.md)。下表列出各前端模块的入口和权限。

| 模块 | 页面 | 说明 |
| --- | --- | --- |
| 认证 | 登录（密码/验证码/通行密钥/第三方）、注册、找回密码、重置确认、MFA 二次验证、OAuth 授权确认、第三方回跳、登出 | 单点登录时按应用许可自动选中唯一组织，或让用户在多个组织中选择 |
| 账户中心 | 基础信息、密码与安全（MFA/通行密钥）、第三方登录、会话管理、SSH 公钥 | 由右上角用户菜单进入，按需加载 SSH 公钥 |
| 管理 | 用户和群组列表、重设密码、[下载导入模板](./public/user-import-template.xlsx)、批量导入、注册和 SSH 公钥共享设置 | 组织管理员仅管理本组织及下级人员；群组管理仅限平台管理员 |
| 认证安全 | 应用、证书和身份提供者的新增与编辑 | 组织管理员仅管理本组织专属应用，选项由 `/api/application/options` 提供 |
| 登录页外观 | 应用编辑页「主题与个性化」内嵌编辑器（分组表单 + 实时预览 + JSON 导入导出） | 逐应用；随应用提交完整外观并兼容旧字段，见 `docs/login-config.md` |
| 审计 | 登录会话、撤销会话、操作日志（按账号查询、导出当前页） | 组织管理员只读查看本组织及下级成员的登录会话和操作记录；平台管理员可查看全平台并撤销会话 |
| 工作台 | 问候区 + 安全概览（MFA/通行密钥/邮箱/手机）+ 账号信息 + 安全建议 + 最近登录 + 按角色区分的快捷入口 | 登录后默认页 `/workspace` |

## 与 `ui/` 的差异（有意为之）

- 删除 vben-form、vxe-table、@vben/* 全部运行时依赖；表格/表单回归 Naive UI 原生组件。
- 删除动态菜单（`/menu/all`）与 `import.meta.glob` 动态路由注入，改静态路由 + 角色过滤。
- 删除 refresh token、登录过期弹窗（后端无 refresh 接口，二者形同虚设）。
- 删除多标签页、锁屏、水印、偏好设置抽屉、保持滚动/缓存、主题内置方案切换。
- 删除 demo 页（form/table/naive 示例）与未被路由引用的 profile/fallback 变体。
- i18n 覆盖全部界面文案（不再只限框架层）；业务页、数据文件与校验提示统一走 `src/locales` 词典，中英双语。
- 图标改为内置 SVG（离线可用），不再依赖 iconify 在线接口。
- **品牌位只渲染 Logo，不再拼应用名文字**：展开用长 Logo（`preferences.logoSrc`），收起用短标记（`logoMarkSrc`，取品牌 favicon，方形框内 `object-fit: cover` 裁切）。品牌信息已经在 Logo 图形里，再加标题会重复；宽幅 Logo 直接塞 64px 品牌位还会溢出露字标。
  截图：`docs/screenshots/brand-expanded.png`、`brand-collapsed.png`。
- **账户中心（`views/account`）沿用旧版的信息架构**：一块固定高度（80vh）的圆角面板，
  左侧 240px 竖向菜单 + 右侧子页内容；宽度 ≤ 1024px 时菜单移到面板顶部。子页分区与旧版
  `ui/apps/web-naive` 的 `account/account-board/*` 对应：密码安保 / Passkeys / 双因素认证 /
  第三方登录列表 / 会话卡片列表，头像仍走旧版的 `vue-cropper` 裁剪弹窗（1:1、输出 webp）。
  与旧版不同的是**列表行做了紧凑化**：密码安保是「标签 + 当前值 + 操作」单行，会话卡片是
  「头像 + 会话 ID/标签 + 元信息」一屏读完；旧版那种「值掉到第二行、按钮飞到最右」的排版
  不要再抄回来，也不要换回顶部页签 / 表格这类新版初稿的形态。
  截图见 `docs/screenshots/account-center-basic-info.png`、`account-center-safe-info.png`、`account-center-session.png`、
  `account-center-avatar-cropper.png`（在 5889 dev server + 真实后端上截的）。
- **登录页从“若干散落的 style 字符串 + 偏好设置字段”改为单一配置契约**：
  `preferences.auth` 那套重复字段已删除，登录页外观只由 `src/login-config` 的解析结果决定。
