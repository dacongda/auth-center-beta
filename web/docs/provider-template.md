# 提供商 JSON 模板

在「提供商列表 → 添加提供商 / 编辑提供商」下载[示例](../public/provider-template.json)，把 example.org 改成真实服务地址。选择「导入 JSON 模板」后，只需在弹窗中填写 App ID 和 App Secret。取消不会改变编辑页；「确认填入」会将输入和固定配置一起写回，检查后再点「提交」保存。

- `type`、`subType` 使用页面已有的类型和子类型，例如 `Auth` / `OAuth2`。模板用于配置已有服务，不会安装新的协议或支付渠道。
- `fields` 定义弹窗中的问题。每项用 `name` 对应编辑页字段，可设置 `label`、`placeholder`、`required` 和 `default`。已有输入优先于默认值。
- `fixed` 是不必提问的键值对，确认时覆盖同名配置。不能与问题重名、设置 `clientSecret` 或修改记录 ID。`userInfoMap` 可包含 `id`、`name`、`preferredName`、`email`、`phone`。只有固定值时将 `fields` 设为 `[]`。
- 公共字段 `name`、`displayName`、`faviconUrl` 也可使用。未指定的同类型配置保持不变。
- 字符串默认显示文本框，可指定 `type: "textarea"`，或用 `type: "select"` 和 `options: ["A", "B"]` 生成下拉框。`port`、`certId` 使用整数，`enableSSL` 使用布尔值，`userInfoMap` 显示映射表单。`clientSecret` 始终使用密码框，不能设置默认值。
- 可绑定的其他字段：`clientId`、`configureUrl`、`authEndpoint`、`tokenEndpoint`、`userInfoEndpoint`、`jwksEndpoint`、`scopes`、`tokenType`、`subject`、`body`、`linkBody`、`regionId`、`sceneId`、`domain`。具体生效的字段由服务实现决定。

模板大小不超过 256 KB，在浏览器中读取。提交只保存配置值，不保存模板本身；需要复用自定义标签与必填规则时，重新导入即可。
