# 登录页配置契约（v1）

> 目标：登录页的**一切外观与结构**都由一份 JSON 描述。后端只需存储/下发这份 JSON，
> 就能改造登录页，前端无需改代码。
>
> 边界：**配置只管样式与结构，不含文案**。按钮、页签、链接、页脚等文案仍由 i18n 词典
> 提供（`src/locales/*`），因此配置在多语言环境下天然安全。

- 契约定义：`src/login-config/types.ts`
- 运行时校验：`src/login-config/schema.ts`（zod，且与类型做编译期一致性断言）
- 默认值：`src/login-config/defaults.ts`
- 分层解析：`src/login-config/store.ts`
- 渲染层：`src/components/auth/AuthShell.vue`（外壳）+ `views/_core/authentication/login.vue`（表单区）
- 可视化配置：**应用管理 → 应用 → 编辑 → 「主题与个性化」**（管理员）
- 可部署的配置样例：`public/login-config.json`

---

## 1. 分层与优先级（逐应用）

配置是**逐应用**的。应用已有有效的 `loginFormSetting.appearanceJson` 时，以这份完整配置为准，不再叠加本机缓存或静态部署文件；编辑器中的未保存草稿只影响预览。

旧应用首次保存完整外观前，按以下顺序兼容旧数据。后层覆盖前层，深合并（对象逐键递归，**数组整体替换**）：

| 顺序 | 层 | 来源 | 说明 |
| --- | --- | --- | --- |
| 1 | 默认值 | 代码内 `defaults.ts` | 永远存在，保证配置残缺也能渲染 |
| 2 | 本机历史扩展 | `localStorage: login-config:local:app:{clientId}` | 仅在未下发完整配置时兼容，不让旧 Logo 覆盖数据库中的值 |
| 3 | 应用旧字段（legacy） | 后端 `application.loginFormSetting` / `theme` / `logoUrl` | 由 `adapter-application.ts` 转换 |
| 4 | 运行时配置 | `applications["<clientId>"]`（见 §3） | 与旧版部署方式兼容 |
| 5 | 预览草稿 | 配置器内存态 | 不落盘，仅用于实时预览 |

- 合并后统一走 `normalizeLoginConfig()` 校验；**某个分组非法时只回退该分组**，其余分组保留。
- 未知字段会被丢弃（避免脏数据进入渲染层）。
- 保存完整外观后，修改静态文件不再改变已保存的应用。如要更新它，请在应用编辑器中导入对应配置并提交。
- 已无「全局默认」这一层：不同应用要不同外观，请分别写各自的 `applications[clientId]`。

## 2. 字段清单

### layout（布局）

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `mode` | `left \| center \| right` | `right` | 登录面板位置；`center` 不显示品牌区；`left`/`right` 互为镜像（品牌区与面板对调） |
| `panelWidth` | number(240–2000) | `480` | 面板容器宽度（px） |
| `panelGutter` | number(0–400) | `112` | 双栏时登录框距其所在侧边缘的距离（px）；左右互换时随登录框移动 |
| `asideGutter` | number(0–400) | `152` | 双栏时 Logo 展示区距另一侧边缘的距离（px）；单栏时不生效 |
| `panelMaxWidth` | number(200–1600) | `400` | 面板卡片最大宽度（px） |
| `panelRadius` | number(0–80) | `12` | 面板圆角（px） |
| `panelPadding` | number(0–120) | `26` | 面板内边距（px） |
| `panelShadow` | `none \| sm \| md \| lg` | `md` | 面板阴影 |
| `divider` | `none \| line \| gradient \| glow` | `gradient` | 品牌展示区与登录面板之间的分隔样式；隐藏品牌区/窄屏时不显示 |
| `asideVisible` | boolean | `true` | 宽屏是否显示品牌区 |
| `asideWidth` | number(0–2000) | `0` | 品牌区宽度（px），`0`=自适应 |
| `gap` | number(0–400) | `0` | 分栏间距（px） |
| `breakpoint` | number(320–2400) | `900` | 视口小于该值时隐藏品牌区、面板居中 |

### background（背景）

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `type` | `color \| gradient \| image` | `color` | 背景类型 |
| `color` | string | `""` | 纯色；**空串表示跟随主题背景色** |
| `gradient` | string | `linear-gradient(...)` | 渐变，如 `linear-gradient(135deg,#eef4ff,#fdf2f8)` |
| `imageUrl` | string | `""` | 背景图（相对路径或绝对 URL） |
| `imageFit` | `auto \| contain \| cover` | `cover` | 图片填充方式 |
| `imagePosition` | string | `center` | 图片位置 |
| `blur` | number(0–64) | `0` | 背景模糊（px） |
| `overlay` | string | `""` | 遮罩色，如 `rgba(0,0,0,.35)`；空串不加遮罩 |

### brand（品牌）

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `nameVisible` | boolean | `true` | 显示应用名（品牌区；居中/窄屏时回到面板内） |
| `subtitleVisible` | boolean | `true` | 显示副标题（i18n `app.subtitle`） |
| `logoVisible` | boolean | `true` | 品牌区是否显示 Logo |
| `logoLight` | string | `/AuthCenterLogo.svg` | 浅色 Logo |
| `logoDark` | string | `/AuthCenterWideDarkLogo.svg` | 深色 Logo（暗色模式自动切换） |
| `logoHeight` | number(8–400) | `46` | 品牌区 Logo 高度（px） |
| `panelLogoVisible` | boolean | `true` | 表单上方是否显示 Logo |
| `panelLogoRule` | `all \| side-only \| top-only` | `all` | Logo 出现在哪些位置 |
| `panelLogoHeight` | number(8–400) | `34` | 表单 Logo 高度（px） |

### theme（主题，仅作用于登录页）

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `primaryColor` | string | `hsl(212, 100%, 45%)` | 主色（支持 hsl/rgb/hex），留空跟随主题。不能解析的值禁止提交；读取旧数据时仅回退主色。 |
| `radius` | number(0–4) | `0.5` | 圆角（**rem**，与 Naive UI 主题一致） |
| `fontFamily` | string | `""` | 字体族；空串用系统字体栈 |

> 明暗模式不在配置里：它属于用户偏好（右上角切换 / 跟随系统），登录页沿用同一开关。

### form（表单）

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `tabsVisible` | boolean | `true` | 是否显示登录方式页签 |
| `tabsStyle` | `line \| bar \| segment` | `line` | 页签风格 |
| `showTabsIfSingle` | boolean | `false` | 仅一种登录方式时是否也显示页签 |
| `labelPlacement` | `top \| left` | `top` | 标签位置 |
| `showLabels` | boolean | `false` | 是否显示字段标签 |
| `inputSize` | `small \| medium \| large` | `large` | 输入框尺寸 |
| `inputRadius` | number(0–80) | `6` | 输入框圆角（px） |
| `inputHeight` | number(0–200) | `0` | 输入框高度（px），`0`=按 size |
| `buttonSize` | `small \| medium \| large` | `large` | 按钮尺寸 |
| `buttonType` | `primary \| default \| tertiary` | `primary` | 按钮样式 |
| `buttonRadius` | number(0–80) | `6` | 按钮圆角（px） |
| `buttonBlock` | boolean | `true` | 按钮撑满宽度 |
| `inputStyle` | string | `""` | **legacy**：追加的原始 CSS |
| `buttonStyle` | string | `""` | **legacy**：追加的原始 CSS |

### methods（登录方式）

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `enabled.password` | boolean | `true` | 启用密码登录 |
| `enabled.code` | boolean | `true` | 启用验证码登录 |
| `enabled.passkey` | boolean | `true` | 启用 Passkey 登录 |
| `order` | `("password"\|"code"\|"passkey")[]` | `["password","code","passkey"]` | 顺序；首项为默认方式 |

> 实际可用性 = 配置启用 ∩ 应用 `loginMethods`（后端能力）。配置只能收窄，不能凭空开启。

### thirdParty（第三方登录）

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `visible` | boolean | `true` | 是否显示第三方登录区 |
| `mode` | `both \| icon \| text` | `both` | 展示形式 |
| `size` | `small \| medium \| large` | `large` | 按钮尺寸 |
| `gap` | number(0–80) | `8` | 按钮间距（px） |
| `divider` | boolean | `true` | 上方分隔线 |
| `style` | string | `""` | **legacy**：追加的原始 CSS |

### links / footer / widgets

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `links.registerVisible` | boolean | `true` | 显示「注册」链接 |
| `links.forgetVisible` | boolean | `true` | 显示「忘记密码」链接 |
| `links.align` | `between \| center \| start \| end` | `between` | 链接对齐 |
| `footer.visible` | boolean | `false` | 显示页脚（版权行，文案 = `© {year} {应用名}`） |
| `footer.align` | `center \| start \| end` | `center` | 页脚对齐 |
| `widgets.themeSwitch` | boolean | `true` | 显示主题切换 |
| `widgets.localeSwitch` | boolean | `true` | 显示语言切换 |
| `widgets.position` | `top-right \| top-left \| bottom-right \| bottom-left` | `top-right` | 挂件位置 |

### 其它

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `version` | number | `1` | 契约版本，用于后续迁移 |
| `customCss` | string | `""` | 逃生口：原样注入的 CSS（仅管理员可改） |
| `legacy.panelStyle` | string | `""` | 旧版面板内联样式串，优先生效 |
| `legacy.backgroundStyle` | string | `""` | 旧版背景内联样式串，优先生效 |

## 3. 运行时生效方式（逐应用）

前端启动时（`src/main.ts`）会 `GET` 一次配置**文档**，文档按 `clientId` 索引各应用的配置：

```bash
# 默认
/login-config.json            # = public/login-config.json 打包产物，部署后可原地编辑

# 也可指向任意地址（例如后端接口）
VITE_LOGIN_CONFIG_URL=https://sso.example.com/api/login-config
```

文档结构：

```json
{
  "version": 2,
  "applications": {
    "6c85aea839904b6ba036900def5ed4e5": {
      "layout": { "mode": "center", "panelRadius": 20, "divider": "none" },
      "theme": { "primaryColor": "hsl(280, 80%, 55%)" }
    },
    "another-client-id": {
      "background": {
        "type": "image",
        "imageUrl": "/login-bg.jpg",
        "blur": 6,
        "overlay": "rgba(15,23,42,.45)"
      },
      "methods": { "order": ["code", "password", "passkey"] }
    }
  }
}
```

- 键是应用的 **`clientId`**（没有 clientId 时回退成 `id`），与登录页实际加载的应用一致。
- 每个应用的配置可以是**完整配置**，也可以是**局部 patch**（只写要改的字段），其余字段取默认值与应用旧字段。
- 请求失败（404 / 网络错误 / JSON 非法）时**静默回退默认值**，不影响启动；控制台仅在有非法字段时告警。
- **兼容旧格式**：若文件里没有 `applications` 字段（整份就是一个配置对象），会被当成「所有应用的兜底」并在控制台给出迁移提示——这是历史行为，不建议继续使用。

## 4. 应用保存与登录页读取

管理员使用 `POST /api/application` 或 `PUT /api/application` 提交应用时，`loginFormSetting.appearanceJson` 包含序列化后的单应用 v1 JSON **字符串**，不是 §3 的多应用文档。后端校验版本、长度（最多 65,536 个 UTF-16 代码单元）、深度和保留键，并沿用现有 `login_form_setting` JSON 列，不新增列。

编辑器通过 `GET /api/application` 读取；登录和注册通过 `GET /api/group/getGroupWithApplication` 的 `defaultApplication` 读取同一字段。外观会公开给未登录的用户，不能包含凭据。部署时请先更新后端，再启用新前端，避免旧后端忽略扩展字段。首次保存前，请核对当前浏览器导入的历史扩展和部署文件。

**区分外观与权限**：`links.registerVisible` 仅决定是否展示注册链接。是否允许注册由顶级群组的「禁止注册」开关决定。首次创建的 `built-in` 默认禁止注册，升级不会覆盖原设置。

**组织选择不由外观 JSON 控制**。OIDC 请求使用 `client_id`，登录页据此以 `clientId` 查询上述接口。未指定组织时不发送 `groupName`：接口在 `loginGroups` 中只返回应用允许且配置了默认应用的顶级组织。只有一个时自动选中；多个时先展示应用品牌与「登录组织」选择器，选定后跳转到该组织的登录页并隐藏选择器。显式链接 `/auth/login/{groupName}` 只能预选获许可的组织，且不再展示组织选择。不带 `client_id` 的裸访问 `/auth/login` 由平台管理员在「系统管理 → 默认登录组织」配置，失效时回退 `built-in`；也可选择「由用户选择（无默认组织）」，此时 `loginGroups` 返回全部配置了可用默认应用的顶级组织，点击后跳转到对应组织的登录页。详见[群组与应用授权](../../docs/system-guide.md#31-群组角色与应用授权)。

## 5. 旧字段兼容

应用编辑里已有的 `loginFormSetting` / `theme` / `logoUrl` 仍生效，映射关系：

| 旧字段 | 映射到 |
| --- | --- |
| `loginFormSetting.loginPanel.rule`（left/right/center） | `layout.mode` |
| `loginFormSetting.formLogo.visible` | `brand.panelLogoVisible` |
| `loginFormSetting.formLogo.rule` | `brand.panelLogoRule` |
| `loginFormSetting.input.style` | `form.inputStyle` |
| `loginFormSetting.loginButton.style` | `form.buttonStyle` |
| `loginFormSetting.thirdPartLogin.style` | `thirdParty.style` |
| `loginFormSetting.thirdPartLogin.visible` | `thirdParty.visible` |
| `loginFormSetting.loginPanel.style` | `legacy.panelStyle` |
| `loginFormSetting.loginBackground.style` | `legacy.backgroundStyle` |
| `theme.primaryColor` / `theme.radius`（rem 字符串） | `theme.primaryColor` / `theme.radius`（number） |
| `logoUrl` / `logoDarkUrl` | `brand.logoLight` / `brand.logoDark` |

保存时同步兼容字段与两套 Logo。仅导出旧字段是**有损**的：尺寸类字段（panelWidth、inputRadius 等）无法用旧字段表达。

## 6. 配置器（应用编辑页「主题与个性化」）

- **逐应用**：所有编辑与保存只作用于当前应用。多应用文档按 `clientId`（无则 `id`）匹配；缺少该应用时拒绝导入。
- **保存**：完整配置与兼容字段随应用提交；成功后清理该应用的旧本地覆盖，失败时保留未保存草稿。
- **导入/导出**：导出的是一份**逐应用配置文档**（`{ version: 2, applications: { "<clientId>": {...} } }`），可直接并入 `login-config.json` 或交给后端持久化；也可导出旧字段补丁。
- **导入**：既支持逐应用文档（自动取当前应用那一项），也支持单应用的配置补丁/完整配置。
- **预览**：右侧是真实组件（`AuthShell` + `Login` / `Register`）渲染，不是截图。
  - 「登录页 / 注册页」可切换：同一份配置同时作用于两者（注册页的输入框尺寸、按钮形态、外壳布局/背景/品牌/主题都来自这份配置）。
  - 预览**宽高都可调**：宽（自适应 / 手机 390 / 平板 820 / 笔记本 1280 / 宽屏 1600）+ 高（360–1400px，默认 640）。
    宽度低于「响应式断点」时会真实切换成窄屏布局（隐藏品牌区、面板居中），可直接对照手机端效果。
  - 预览不提交、不发码、不跳转到第三方。自定义 CSS 仅在正式认证页加载，避免改变管理后台。
- **校验**：任何非法值都会在顶部以 warning 列出，并按分组回退默认值。

本地（mock 数据）实际渲染效果：

| 默认登录页（右侧分栏） | 登录页外观编辑器（现内嵌于「应用编辑 → 主题与个性化」，左表单 / 右实时预览） |
| --- | --- |
| ![登录页](../docs/screenshots/login-page.png) | ![配置器](../docs/screenshots/login-config-editor.png) |


## 7. 安全边界

- `customCss` / `legacy.*Style` 会被原样注入或内联，等价于「管理员的 CSS 权限」。
  不要允许非管理员编辑配置，也不要导入来源不明的样式。
- 配置不参与登录逻辑判定（登录方式是否可用仍由应用 `loginMethods` 与后端校验决定），
  因此配置被篡改也不会绕过认证。
