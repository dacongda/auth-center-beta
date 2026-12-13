# SSH 公钥

在 **账户设置 → SSH 公钥** 粘贴一条 OpenSSH 公钥或选择 `.pub` 文件。可添加多把，支持 Ed25519、RSA 和 ECDSA；同一用户即使更换注释，也不能重复导入同一把密钥。不接受私钥。这些密钥供应用读取，不是 HuiPass 登录用的通行密钥。登录、个人资料和用户列表不加载公钥。

## 应用读取

管理员在群组编辑页选择共享方式。应用只能查询其 `groupIds` 授权的群组及这些群组的下级群组，不能向上访问父组，也不能访问授权范围以外的用户。指定 `userId` 时，只在所请求群组及其子树内匹配；批量读取时，所请求群组必须开启批量共享，向下遍历遇到未开启批量共享的子组便跳过该分支。所有群组默认要求指定用户。已禁用的账号不对应用提供公钥。

服务端使用 HTTPS 和 HTTP Basic（用户名为 `client_id`，密码为 `client_secret`），不要在浏览器或 URL 中传客户端密钥。以下命令仅在可信服务端运行；curl 会提示输入 secret。

```sh
# 两种模式都允许：指定本组成员的精确用户 ID，不是邮箱或显示名
curl --user "$CLIENT_ID" --get "$BASE_URL/api/groups/42/ssh-keys" --data-urlencode 'userId=alice'

# 仅开启批量共享时允许：遍历本组公钥
curl --user "$CLIENT_ID" "$BASE_URL/api/groups/42/ssh-keys?limit=100"
```

成功时 `data.items` 为公钥列表，每项包含 `id`、`userId`、`publicKey` 和 `fingerprint`。若 `data.nextAfterId` 有值，将其作为下一页的 `afterId` 并保留其他查询条件；否则即为最后一页。`limit` 默认 100，最大 200。应用未获群组授权或群组不允许批量读取时返回 HTTP 403。已授权范围内，无匹配公钥返回空列表。

## 用户自己的密钥

以下接口使用已有的用户登录会话，不接受应用凭据或代办用户 ID：

| 方法 | 路径 | 操作 |
| --- | --- | --- |
| GET | `/api/account/ssh-keys` | 按需列出本人的密钥、名称、指纹和导入时间 |
| POST | `/api/account/ssh-keys` | 导入公钥，可附上名称，例如 `{"publicKey":"ssh-ed25519 …","name":"工作电脑"}` |
| PUT | `/api/account/ssh-keys/{id}` | 仅修改本人的公钥名称，如 `{"name":"备用电脑"}`，长度为 1–100；公钥及指纹不变 |
| DELETE | `/api/account/ssh-keys/{id}` | 删除本人的指定公钥 |

移除公钥或变更群组策略后，后续查询按最新配置返回；应用已自行复制的公钥不会自动被撤回。
