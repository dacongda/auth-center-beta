# gln-lh 服务器 SSH 登录接入：规划与实施结果（v4）

> **状态**：Linux 端主体已于 2026-12-22 在 `gln-lh` 实施并验证。后续按用户要求：直接修复了线上 AuthCenter 数据库中 `zdlab-auth` 应用的失效群组引用并授予 `zdlab-manage`（19）访问；`gln-lh` 已配置 `admin_group_id=19`，但该群组当前没有带 SSH 公钥的成员，管理员代办仍在等待公钥。AuthCenter 代码仓库另已修复“失效群组引用导致内建管理员无法保存 / 组织管理员不可见（含仅虚拟群组场景）”的问题，测试 305 项通过（尚未部署线上新镜像）。
>
> - `gln-lh`：SSH 别名指向 `10.23.55.159:2333`，主机名 `node1.dscp.cn`，Ubuntu 22.04.5。
> - AuthCenter 虚拟群组 **zdlab**：group id 6，当前 4 个用户，ID 为纯数字。
> - AuthCenter 群组 **zdlab-manage**：group id 19，用户要求用该组公钥实现管理员代办。
> - 本地 Linux 组 **zdlab**：现有共享组，新受管用户加入该组访问既有的 conda/Python 和共享代码目录。

## 1. 最终确定的约束

1. 不修改 AuthCenter；只改 Linux 服务器端。
2. 用户以 AuthCenter `userId` 原样作为 SSH 用户名；现有 4 个 ID 都是 15 位纯数字，接受 `useradd --badname` 方案。
3. 访问群组仅限 AuthCenter 虚拟群组 zdlab（id 6）；只通过现有 `/etc/ssh/huipass-zdlab/client.json` 和现有 `GET /api/groups/{groupId}/ssh-keys` 读取公钥。
4. **现有账号、旧 `Match User zdlab` 配置、旧助手和既有 home/密钥先不处理**；新机制只对新受管数字账号生效。
5. 新受管用户是普通用户，无 sudo，密码锁定，属于本地组 zdlab。
6. 新受管用户 home 为 `/mnt/code-disk/user/<ID>`；现有 `zdlab` 等账号继续原 home。
7. 用户要求 `/mnt/fast-disk/code`，经确认为笔误，实际使用现有 `/mnt/code-disk/code`，对这些用户开放读写；并确认每个 home 下软链接名为 `code`。
8. 管理员代办用于 zdlab-manage 群组公钥；因为现有接口不返回管理员字段，原“本地管理员名单”方案已改为读取 zdlab-manage 组公钥。该组当前不可读（403），待授权。

> **2026-12-22 后续进展**：
> - 线上库已直接修复：`application 2 (zdlab-auth)` 的 `group_ids` 从失效的 `{8}` 清理为 `{}`，`virtual_group_ids` 更新为 `{6,19}`；同时清理了 `application 1 (default)` 的失效引用 `2`。备份在 auth 主机 `/mnt/fast-disk/docker-compose-files/auth-center/backups/auth_center-before-groupfix-20261222-143148.dump`。
> - 线上 `GET /api/groups/19/ssh-keys` 已返回 200，但当前 0 条公钥：群组 19 仅成员 `dacongda`，该账号没有登记 SSH 公钥；需给管理员添加公钥或把带公钥的管理员加入 zdlab-manage（另一个 `manage` 群组 7 有 `jrp` 的 2 把公钥）。
> - `gln-lh` `/etc/huipass-ssh/config.json` 已设 `admin_group_id=19` 并同步；因 0 条管理员公钥，各授权文件仍只有用户自己的公钥。
> - AuthCenter 代码已修复孤儿群组引用：`ManagementScope.Applications` 忽略已不存在的群组引用、`ApplicationController.Save` 在保存时清理失效的普通/虚拟群组引用、`GroupController.Delete` 删除实体群组时同步清理应用与角色规则引用；新增 PostgreSQL 集成测试，完整测试 305/305 通过。尚未构建/部署线上新镜像。

## 2. 实机现状（勘察结论）

| 项目 | 情况 |
| --- | --- |
| 现有 SSH 接入 | `/etc/ssh/huipass-zdlab/client.json`（root:huipass-keys 0640）与旧助手 `/usr/local/bin/huipass-authorized-keys` 请求 `https://auth.i.gxmzu.icu/api/groups/6/ssh-keys`；`Match User zdlab` 将该组全部公钥用于共享 `zdlab` 账号。按“现有的先不处理”，该配置原样保留。 |
| zdlab 虚拟群组 | 4 个用户：`202512143002097`、`202512143002099`、`202512143002100`、`202512143002122`，每人 1 把公钥，无重复指纹。 |
| 本地账号 | `zdlab`(1000，NOPASSWD sudo)、`dscp`(1001)、`nginx`(1002)、`ntp`(1003)、`redis`(1017)、`huipass-keys`(997)。4 个 AuthCenter 数字 ID 原先都不存在。本地组 zdlab 原先仅成员 `zdlab`。 |
| 存储 | `/mnt/code-disk` 是本地 ext4 `/dev/sdb`（880G，剩余约 685G）；`/mnt/fast-disk` 不存在。`/mnt/code-disk/code` 原为 `zdlab:zdlab 0755`，内部含 755/775 目录和 644/664 文件。 |
| conda/Python | 无 `/opt/conda`；`/home/zdlab/miniconda3`（conda 26.9.3）和 `miniconda2` 可被 zdlab 组访问，系统有 `/usr/bin/python3`。 |
| 纯数字用户名 | `useradd` 默认拒绝；`useradd --badname -m -U` 可用；`groupadd` 不支持数字组名，因此使用 `useradd -U` 自动创建同名数字主组。`usermod -aG zdlab <数字ID>` 可用。 |
| SSH 版本 | OpenSSH 8.9p1；支持 `Match Group ... User *,!zdlab` 模式及 `AuthorizedKeysFile` 绝对路径。 |

## 3. 已实施的 Linux 端改动

### 3.1 同步服务

- 脚本：`/usr/local/sbin/huipass-ssh-sync`（root 所有）；配置 `/etc/huipass-ssh/config.json`；systemd：`huipass-ssh-sync.service` + `huipass-ssh-sync.timer`（开机 30 秒后开始，每 60 秒同步；已 enable/active）。
- 只读调用现有 AuthCenter `GET /api/groups/6/ssh-keys?limit=200&afterId=...`，复用现有 `client.json`，不复制、不输出 Secret；只在完整分页和校验后应用新状态；失败保留旧授权文件并写 journal 日志。
- 校验：userId 规则（允许字母/数字/下划线开头及字母数字 `_.-`，长度 ≤32，拒绝 root/系统保留名、`zdlab`、`huipass-keys`）；公钥类型 Ed25519/RSA/ECDSA；Linux 侧重算 SHA256 指纹并与接口值核对；同一指纹归属多用户时拒绝并告警。
- 空快照保护：已有用户时接口返回空集合拒绝清空，需显式配置才允许。
- 状态：`/var/lib/huipass-ssh/uidmap.json`（ID→UID/GID/home）、`state.json`（最后成功时间、当前用户列表、管理员组配置）；运行锁避免并发同步。

### 3.2 账号、home 与授权文件

已为 4 个 ID 创建本地账号：

| 用户 ID | UID/GID | 本地组 | home |
| --- | --- | --- | --- |
| `202512143002097` | 20000/20000 | zdlab | `/mnt/code-disk/user/202512143002097` |
| `202512143002099` | 20001/20001 | zdlab | `/mnt/code-disk/user/202512143002099` |
| `202512143002100` | 20002/20002 | zdlab | `/mnt/code-disk/user/202512143002100` |
| `202512143002122` | 20003/20003 | zdlab | `/mnt/code-disk/user/202512143002122` |

- 账号由 `useradd --badname -m -U -u <UID> -d /mnt/code-disk/user/<ID> -s /bin/bash` 创建；无 sudo 等特权组；`passwd -S` 显示 `L`（密码锁定）。
- home 权限 0700，属主为对应用户；`/mnt/code-disk/user` 为 root:root 0755。
- 每个 home 创建软链接 `code -> /mnt/code-disk/code`，属主为对应用户。
- 授权文件目录 `/etc/huipass-ssh/authorized_keys/`（root:root 0755）；每用户文件 root:root 0644，内容仅该用户当前有效公钥；管理员公钥待 zdlab-manage 授权后以固定 `environment="HUIPASS_ACTOR=...",environment="HUIPASS_TARGET=..."` 选项加入。
- 从快照消失的受管用户：删除其授权文件、保留账号与 home；用户重新出现后重新写入授权文件。服务只管理自己 UID 映射中的账号，不接管同名本地账号。

### 3.3 sshd 配置

保留原配置和旧助手，末尾追加（已 `sshd -t` 通过并 `systemctl reload ssh`）：

```text
Match Group zdlab User *,!zdlab
    AuthorizedKeysFile /etc/huipass-ssh/authorized_keys/%u
    AuthorizedKeysCommand none
```

- 新数字账号加入本地组 zdlab，命中新块，只读 root 管理的授权文件；旧 `Match User zdlab` 仍命中共享 zdlab 账号并使用旧助手；两者互不覆盖。
- 非 zdlab 组本地账号（root、dscp 等）不匹配该块，既有 `~/.ssh/authorized_keys` 行为不变。
- 旧 `Match User zdlab`、旧助手和共享账号的既有密钥未改动。

### 3.4 共享代码目录与登录环境

- `/mnt/code-disk/code` 已递归 `chmod g+rwX`，目录设置 setgid（目录 2775、普通文件 664），属主/组保持 `zdlab:zdlab`；4 个受管用户加入本地组 zdlab 后可读写整个目录。
- `/etc/profile.d/huipass-zdlab.sh`：本地组 zdlab 成员的登录 shell 将 `/home/zdlab/miniconda3/bin` 加入 PATH（避免重复），并设置 umask 002。
- `/etc/profile` 末尾在 `umask 0022` 之后添加 zdlab 组条件 `umask 002`（否则 `/etc/profile` 会覆盖 profile.d 的 umask）。
- 现有 `/home/zdlab`、conda 目录和 `/mnt/code-disk/code` 的位置未迁移；管理员需要时仍可按现状访问。

## 4. 验证结果

- 4 个数字账号创建成功、UID 20000–20003、属于本地组 zdlab，密码锁定、无 sudo。
- 以临时测试公钥验证 `202512143002097` 登录成功：`HOME=/mnt/code-disk/user/202512143002097`，`~/code` 指向 `/mnt/code-disk/code` 且可创建/删除文件；`bash -lc` 可见 conda 26.9.3，umask 为 0002；`sudo -n true` 因需要密码失败。
- 尝试以 `202512143002099` 登录但使用不属于该用户的测试公钥被拒绝（Permission denied）。
- 临时测试公钥已通过重新同步移除；当前每个授权文件仅 1 行（该用户自己的公钥）。
- 旧 `ssh gln-lh`（用户 zdlab）在 sshd reload 后仍可登录。
- 同步服务重复执行保持幂等，systemd timer 已启用，首轮 journal 显示成功读取 4 个用户并同步完成。
- `sshd -t` 通过；AuthCenter 未发生任何改动。

## 5. 回滚与备份

备份目录：`/root/backup-huipass-ssh-20261222-220222/`，包含原 `sshd_config`（及 `sshd_config.before-match`）、`huipass-zdlab/`、旧助手、`zdlab` 的手工 `authorized_keys`、`profile.before`，以及代码目录权限清单 `code_perms_before.txt`。

回滚步骤（如需）：

1. `sudo systemctl disable --now huipass-ssh-sync.timer`。
2. 恢复 `/etc/ssh/sshd_config` 为备份文件中的 `sshd_config.before-match`（即只保留原 `Match User zdlab`），`sudo sshd -t && sudo systemctl reload ssh`。
3. 恢复 `/etc/profile` 为 `profile.before`；删除 `/etc/profile.d/huipass-zdlab.sh`。
4. 新增数字账号、`/mnt/code-disk/user/*`、`/etc/huipass-ssh`、`/var/lib/huipass-ssh` 可按需保留或由管理员清理；本次不自动删除。
5. `/mnt/code-disk/code` 权限可按 `code_perms_before.txt` 恢复（文件较大，225MB，位于 root 备份目录）。

## 6. 尚未完成：管理员 zdlab-manage 群组

- 需求：zdlab-manage（群组 id 19）的公钥可以登录所有受管普通用户（管理员代办）。
- 当前阻塞：用现有 `/etc/ssh/huipass-zdlab/client.json`（应用 Client ID `7a8ee5d9df7c4d9bb302316b29fba782`）请求 `GET /api/groups/19/ssh-keys` 仍返回 **403 `应用无权访问此群组`**；群组 6 正常返回 4 个用户的公钥。
- 需要在 AuthCenter 现有管理界面中，将 zdlab-manage（id 19）加入该应用的正确授权：
  - 若为虚拟群组：应用编辑页的“可用虚拟群组”（`virtualGroupIds`）中选中该组，并在 zdlab-manage 群组中开启“批量读取 SSH 公钥”；
  - 若为普通群组：在应用的“可用群组”/`groupIds` 中授权该组（含其子树），并开启该群组的“批量读取 SSH 公钥”。
  - 也可提供另一个在 gln-lh 上可读取群组 19 的现有 `client.json` 路径。
- 授权可用后，将 `/etc/huipass-ssh/config.json` 的 `admin_group_id` 从 `null` 改为 `19`，执行 `sudo systemctl start huipass-ssh-sync.service`，同步脚本即为每个受管用户授权文件追加 zdlab-manage 成员公钥及 `HUIPASS_ACTOR`/`HUIPASS_TARGET` 环境选项；之后可用管理员密钥验证 `ssh -o User=<受管ID> gln-lh` 登录。
- 限制：管理员必须是 zdlab-manage 组且有有效公钥；管理员可登录范围仅本机由 zdlab 快照创建且启用的受管普通用户，不包含 root、系统账号、未受管本地账号或共享 `zdlab` 账号。由于现有接口不返回管理员字段，依赖 zdlab-manage 群组本身表示管理员身份；管理员变更由 AuthCenter 群组维护后，下一次同步生效（默认 60 秒）。

## 7. 其他限制与后续注意

1. 只发现 zdlab 中配置了至少一把有效公钥且启用的用户；无公钥成员不会自动创建账号。当前 4 个用户均有公钥。
2. 撤销（删除公钥/禁用/移出群组）在下一轮成功同步后生效，最长约 60 秒；不是按连接实时查询。
3. 同步失败时保留上一份授权文件；目前 `max_snapshot_age_seconds` 为 0，不自动在超时后清空授权文件（此前规划中的超时保护尚未启用，待确认是否设置阈值）。
4. 现有 `/home/zdlab` 及 conda 对 zdlab 组可读，其中部分目录/文件对组可写；新用户加入 zdlab 组后也共享该访问。未改动既有权限，如需只读/防投毒需另行评审。
5. 现有共享 `zdlab` 账号仍可由旧助手接受 zdlab 虚拟群组全部公钥并具备 NOPASSWD sudo（按“现有的先不处理”保留）；后续建议单独收紧。
6. 当前全局 `PermitRootLogin yes`、`PasswordAuthentication yes` 保持原状；新受管账号密码锁定，仅允许公钥。
7. 共享代码目录新文件是否可被其他 zdlab 成员修改依赖登录 shell 的 umask 002（已通过 `/etc/profile` 为交互登录设置）；非登录方式创建文件可能仍受调用进程 umask 限制。
