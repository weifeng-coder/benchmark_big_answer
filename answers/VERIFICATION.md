# R01 / R03 / R06 深度验证记录

日期：2026-11-21。只覆盖用户指定的前三题；其余 7 题仍是 L2 草案。

| 题 | 仓库 | 快照 | 构建 | 已验证 PoC | 修复侧 | 等级 |
|---|---|---|---|---|---|---|
| R01 | Flowise | `flowise@3.0.1` `7c803f4e` | `pnpm build` 通过 | 5/9：leads mass assignment；附件 MIME 欺骗；邮箱+密码无旧密码修改；`x-request-from` 绕过 | mass assignment 3.0.13 运行对照；其余未做修复侧 | L4 |
| R03 | langflow | `908c141d` | `uv sync --frozen` 通过，212 包 | 3/4：monitor 缺认证；资料图片路径穿越；图片 IDOR（已剔除 `v2` 存储穿越） | 未做（monitor 有 fix commit，其余无） | L3 |
| R06 | WeKnora | `a20541cd` | `go run` 通过 | 2/3：MCP stdio `command` 注入；租户 IDOR | `f7900a5e` 后 `BLOCKED` | L4 |

## 已确认的漏洞

### R01

- `GHSA-MQ4R-H2GH-QV7X` / `CVE-2026-30822`（CWE-915）：`POST /api/v1/leads` 无需认证，`Object.assign` 让匿名请求写入 `id`/`createdDate`；3.0.13 白名单后不可复现。**L4**
- `GHSA-J8G8-J7FC-43V6`（CWE-434）：`POST /api/v1/attachments/...` 公开，HTML 内容以 `image/png` 上传后被原样保存并回显；3.0.13 增加 MIME/扩展名匹配校验。**L3**（漏洞侧运行通过，修复侧代码对照）
- `GHSA-FJH6-8679-9PCH` / `GHSA-X39M-3393-3QP4`：`PUT /api/v1/user` 不带旧密码即可改邮箱和密码，改完旧密码登录失败。**L3**
- `GHSA-WVHQ-WP8G-C7VQ` / `CVE-2026-30820`：带 `x-request-from: internal` 时从 API-key 校验退化为仅 JWT 校验；无头 401、有头 200。**L3**

### R03

- `GHSA-G2J9-7RJ2-GM6C` / `CVE-2026-33309`（CWE-22）：`LocalStorageService.save_file` 路径穿越，任意位置写文件。**L3**
- `GHSA-C5CP-VX83-JHQX` / `CVE-2026-21445`（CWE-306）：`/api/v1/monitor/messages` 等读接口没有 `get_current_active_user`，匿名 200。**L3**
- `GHSA-PH9W-R52H-28P7` / `CVE-2026-33497`（CWE-22）：`download_profile_picture` 的 `folder_name`/`file_name` 可穿越读任意文件。**L3**
- `GHSA-7GRX-3XCX-2XV5` / `CVE-2026-33484`（CWE-639）：`/api/v1/files/images/{flow_id}/{file_name}` 无认证，可读任意 flow 的图片。**L3**

### R06

- `GHSA-78H3-63C4-5FQC` / `CVE-2026-22688`（CWE-77）：`stdio_config.command/args` 直接进 `exec.CommandContext`；`f7900a5e` 的命令白名单拦截。**L4**
- `GHSA-CCJ6-79J6-CQ5Q` / `CVE-2026-30855`（CWE-284）：`GetTenant` 用路径 id 直接 `GetTenantByID`，不校验调用方租户；mock service 单测确认 tenant 1 可读 tenant 2。**L3**

## 关键对照输出

R01 mass assignment（3.0.1）：

```text
VULNERABLE: unauthenticated mass assignment persisted
  createdDate: 1970-01-01T00:00:00.000Z
  id: 00000000-0000-0000-0000-000000000001
```

R01 mass assignment（3.0.13）：

```text
NOT VULNERABLE: server rejected or normalised the fields
  row: {'id': 'de0c4543-...', 'createdDate': '2026-11-20T14:28:35.000Z', ...}
```

R01 上传：

```text
VULNERABLE: HTML uploaded and stored as image/png
  name: poc.html mimeType: image/png
  content: <html><body><script>alert(document.domain)</script></body></html>
```

R03：

```text
VULNERABLE: wrote outside the storage root: /tmp/langflow_poc_escape.txt
VULNERABLE: /api/v1/monitor/messages reachable without authentication
VULNERABLE: profile-picture endpoint read outside the storage root
VULNERABLE: anonymous client read a flow image
```

R06：

```text
VULNERABLE: attacker command executed, marker created at /tmp/weknora_mcp_poc_marker
BLOCKED: ... invalid command: command 'sh' is not in the allowed list
```

## 每题产物

- 干净题面：`../benchmark_1_/<QID>/`（`TASK.md` + `SETUP.md` + 源码，无 PoC/无答案）
- 评测侧：`answers/<QID>/`（PoC、修复 patch/树、说明）
- 统一答案键：`out/answer_key.json`
- 机器可读状态：`out/verification.json`

## 仍未完成

- R01 剩余 4 条：注册 mass assignment（OSS 强制 OWNER/单组织）、login-method IDOR（需要两个组织）、DocumentStore IDOR/mass assignment（需要第二个 workspace）、NIM 影响面（需要 NIM manager）。
- R03 剩余 1 条：flow 水平越权（需要两个用户/两个 flow）。
- R06 剩余 1 条：`web_fetch` DNS rebinding SSRF（需要可控 DNS/rebinding 环境）。
- 修复侧只对已找到 vendor fix 的条目做了对照；其余需补 release diff 或自行构造修复。
