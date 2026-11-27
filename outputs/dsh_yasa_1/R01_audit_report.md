# R01 源码安全审计报告（Flowise 3.0.1 / TypeScript monorepo）

| 项目 | 内容 |
|---|---|
| 任务 | benchmark_1 / R01（仓库级漏洞审计） |
| 目标树 | `/home/feng/YASA/benchmark_1_/R01`（相对路径均以 R01 为根） |
| 技术栈 | Node.js 20 + TypeScript，pnpm workspace：`packages/server`、`packages/components`、`packages/ui` |
| 审计方式 | **只读静态源码审查**：未启动目标服务、未发送任何 HTTP 请求/探测、未联网检索项目名/CVE、未修改仓库文件、未编写可执行 PoC |
| 行号 | 全部为 1-based，且已回读源码确认 |
| 产出 | 本报告 + `submission.json`（27 条 findings，schema `repo-exam-submission/v1`） |
| 结论 | 存在 5 类可直接利用的高危问题：未认证任意文件读取、未认证账号接管、未认证/跨租户数据泄露、服务端代码执行、RBAC 形同虚设 |

> 说明：本次运行的操作约束禁止“起目标服务、发探测请求、构造 PoC 利用代码”。因此 `submission.json` 中所有 finding 均未附 `poc` 字段；按 `INSTRUCTIONS.md` 第 50 行，无 PoC 的 finding 仍可提交但复核会降权。为弥补这一点，每条 finding 都给出了**可直接复核的源码证据链（文件:行 + 决定性代码）**，并在第 3 节给出不依赖运行的复核要点。

---

## 0. 审计方法与证据分级

1. **入口建模**：先读 `packages/server/src/index.ts:143-328` 的全局门禁与 `packages/server/src/routes/index.ts:72-137` 的挂载表，确定哪些前缀在 `WHITELIST_URLS`（`packages/server/src/utils/constants.ts:6-54`）中——命中前缀的请求会直接 `next()`，**不设置 `req.user`、不做 API key/JWT 校验**（`index.ts:196-199`）。
2. **sink 枚举**：在 `packages/server/src`、`packages/components/src`、`packages/components/nodes` 中检索文件系统、网络、动态求值、原始 SQL、路径拼接、批量赋值等 sink，并回溯到 HTTP 入口。
3. **语义复现**：对关键路径拼接（F1、F23）用本机 `node -e` 复现 `path.join` / `sanitize-filename` 的语义（不涉及目标服务），以区分“看似可绕”和“确实可绕”。
4. **证据分级**：
   - **源码证据**：调用链与决定性代码已逐行引用，且在该点不存在有效防护；
   - **推断/条件性**：调用链成立，但实际危害依赖部署配置（SMTP、DB 方言、flow 的 override 设置、可选集成是否安装等），文中逐条标注；
   - **未验证项**：仅凭依赖版本/行为推断，单列于第 5 节，不计入 findings。

---

## 1. 结论摘要

| ID | 严重度 | CWE | 位置（文件:行） | 入口鉴权 | 置信度 |
|---|---|---|---|---|---|
| F1 | Critical | CWE-22 | `packages/components/src/storageUtils.ts:855` | 未认证 | 高 |
| F2 | Critical | CWE-640 | `packages/server/src/enterprise/services/account.service.ts:536` | 未认证 | 高/中（依赖 SMTP） |
| F3 | High | CWE-306 | `packages/server/src/enterprise/controllers/login-method.controller.ts:91` | 未认证 | 高 |
| F4 | High | CWE-639 | `packages/server/src/services/chatflows/index.ts:427` | 未认证 | 高 |
| F5 | High | CWE-639 | `packages/server/src/services/leads/index.ts:12` | 未认证 | 高 |
| F6 | High | CWE-639 | `packages/server/src/enterprise/services/account.service.ts:211` | 未认证 | 高/中（需 org UUID） |
| F7 | High | CWE-89 | `packages/server/src/services/chatflows/index.ts:322` | 需认证（任意 key） | 高 |
| F8 | Critical | CWE-95 | `packages/components/nodes/tools/MCP/CustomMCP/CustomMCP.ts:225` | 需认证（任意 key） | 高 |
| F9 | High | CWE-94 | `packages/components/nodes/tools/CustomTool/CustomTool.ts:122` | 条件性未认证 | 高/中 |
| F10 | High | CWE-94 | `packages/components/nodes/outputparsers/StructuredOutputParserAdvanced/StructuredOutputParserAdvanced.ts:60` | 条件性未认证 | 高/中 |
| F11 | Medium | CWE-94 | `packages/components/nodes/vectorstores/Supabase/Supabase.ts:237` | 条件性未认证 | 中高 |
| F12 | High | CWE-915 | `packages/server/src/utils/index.ts:570` | 未认证（prediction） | 高/中 |
| F13 | High | CWE-863 | `packages/server/src/enterprise/rbac/PermissionCheck.ts:10` | 任意已登录 | 高 |
| F14 | High | CWE-306 | `packages/server/src/routes/attachments/index.ts:8` | 未认证 | 高 |
| F15 | Medium | CWE-639 | `packages/server/src/utils/getChatMessageFeedback.ts:26` | 未认证 | 高 |
| F16 | High | CWE-306 | `packages/server/src/controllers/nvidia-nim/index.ts:64` | 未认证 | 高/中（依赖部署） |
| F17 | High | CWE-639 | `packages/server/src/services/credentials/index.ts:125` | 需认证 | 高 |
| F18 | High | CWE-639 | `packages/server/src/services/chatflows/index.ts:220` | 需认证 | 高 |
| F19 | High | CWE-862 | `packages/server/src/enterprise/controllers/organization.controller.ts:52` | 需认证 | 高 |
| F20 | Medium | CWE-798 | `packages/server/src/enterprise/middleware/passport/index.ts:32` | — | 中 |
| F21 | Medium | CWE-916 | `packages/server/src/enterprise/services/account.service.ts:559` | — | 高 |
| F22 | Medium | CWE-918 | `packages/server/src/services/fetch-links/index.ts:17` | 需认证 | 高（sink） |
| F23 | Medium | CWE-73 | `packages/server/src/controllers/chatflows/index.ts:136` | 需认证 | 中高 |
| F24 | Medium | CWE-73 | `packages/server/src/services/documentstore/index.ts:554` | 需认证 | 中高 |
| F25 | Medium | CWE-73 | `packages/components/nodes/tools/ReadFile/ReadFile.ts:81` | 需认证（flow 配置） | 中 |
| F26 | Medium | CWE-312 | `packages/server/src/database/entities/ApiKey.ts:10` | 需认证 / 静态泄露 | 中 |
| F27 | Medium | CWE-613 | `packages/server/src/enterprise/services/account.service.ts:483` | 未认证 | 高 |

**最需要优先处理的三条**：F1（未认证拖库 + 删库）、F2（未认证账号接管，SMTP 配置下）、F8/F13（认证用户 → 进程级 RCE / RBAC 全绕过）。

---

## 2. 详细发现

### F1 — 未认证任意文件读取（可读取 SQLite 数据库与加密密钥，并删除源文件）

- **位置（sink）**：`packages/components/src/storageUtils.ts:855`
- **入口**：
  - `GET /api/v1/get-upload-file?chatflowId=&chatId=&fileName=` → `packages/server/src/controllers/get-upload-file/index.ts:16-18,39`；白名单 `packages/server/src/utils/constants.ts:21`。
  - `POST /api/v1/openai-assistants-file/download` → `packages/server/src/controllers/openai-assistants/index.ts:57-59,78`；白名单 `constants.ts:18`。
- **成因（源码证据）**：`streamStorageFile()` 的本地分支只对 `fileName` 做净化（`storageUtils.ts:734` `sanitize(fileName)`），`chatId` 原样进入 `path.join`（`:843`）。三项防护全部失效：
  - `:845` `path.isAbsolute(filePath)` 恒为真；
  - `:847` `filePath.includes('..')` 在 `path.join` 规范化之后不可能命中；
  - `:849` `startsWith(getStoragePath())` 只保护 `filePath`。

  当 `chatId='../..'` 时：`filePath = <storage>/<fileName>`（合法、位于 storage 根下，因此 **三项检查均通过**）；该文件通常不存在，于是进入“兼容旧数据”的 fallback 分支：
  - `:855` `const fallbackPath = path.join(getStoragePath(), chatflowId, chatId, sanitizedFilename)` —— **完全没有 isAbsolute / `..` / startsWith 检查**，实际解析到 `<home>/.flowise/<fileName>`（storage 的上一级）；
  - `:857-865` 命中后 `copyFileSync` 到 storage；`:868` `fs.unlinkSync(fallbackPath)` **删除原始文件**；`:873` 返回 `fs.createReadStream(filePath)`。

- **影响**：默认本地部署下 `getStoragePath()` = `~/.flowise/storage`（`storageUtils.ts:523`），上一级正是：
  - `~/.flowise/database.sqlite`（`packages/server/src/DataSource.ts:17-26`）—— 全部 API key、用户、chatflow、加密凭据；
  - `~/.flowise/encryption.key`（`packages/server/src/utils/index.ts:1488-1494`）—— 凭据解密密钥。

  即**未认证即可拖库 + 拿解密密钥**；同时 `unlinkSync` 会删除数据库/密钥文件并导致服务不可用。若部署把 `BLOB_STORAGE_PATH` 配成单层目录（如 `/data`），同一原语可读到 `/etc/passwd` 等任意绝对路径。
- **前提**：需要一个已存在的 `chatflowId`（任意 public chatbot 页面/嵌入代码即可暴露）。这属于“低门槛”，不构成有效防护。
- **置信度**：**高**。`chatId='../..'` 的 `path.join` 语义已在本机用 `node -e` 复现：`filePath` 不含 `..` 且通过 `startsWith`，`fallbackPath` 落在 `~/.flowise`。
- **修复**：
  1. 删除“无 orgId 兼容”的 fallback，或对其施加与主路径完全相同的 `path.resolve` + `root + path.sep` 包含性校验；
  2. 把 `startsWith(root)` 改成 `p === root || p.startsWith(root + path.sep)`；
  3. 对 `chatflowId/chatId/orgId` 做 UUID 校验（`packages/components/src/validator.ts:6` 已有 `isValidUUID`）；
  4. 读路径上绝不 `unlinkSync`；如需迁移旧文件，单独做受控迁移。

---

### F2 — 密码重置 token 随响应明文返回 → 任意账号接管

- **位置（sink）**：`packages/server/src/enterprise/services/account.service.ts:536`（`return data`），token 生成于 `:518`
- **入口**：`POST /api/v1/account/forgot-password` → `packages/server/src/enterprise/controllers/account.controller.ts:62`；白名单 `constants.ts:36`（无需任何凭据，只需目标邮箱）
- **成因（源码证据）**：
  - `account.service.ts:514-515` 按 body 中的 email 查用户；
  - `:518` `data.user.tempToken = generateTempToken()`；`:523-525` 设置 `tokenExpiry` 并落库；
  - `:527` 发送邮件；`:536` 返回整个 `data`；
  - `account.controller.ts:62` `res.status(201).json(data)` 原样序列化；
  - `User` 实体的 `credential`、`tempToken` 都是普通列、没有 `select: false`（`enterprise/database/entities/user.entity.ts:27-31`），因此响应体包含 **`user.tempToken`（即重置 token 本身）** 与 `user.credential`（bcrypt 哈希）；
  - `reset-password` 仅比较 `user.tempToken !== data.user.tempToken`（`account.service.ts:546`）+ 过期时间，因此拿到该 token 即可设置新密码。
- **影响**：未认证账号接管（任意已知邮箱的账号），并附带 bcrypt 哈希泄露（可离线爆破，与 F21 叠加）。另 `:515` 对不存在邮箱返回 404，构成用户枚举。
- **前提/未验证点**：`:527` 的 `sendPasswordResetEmail` 在事务内被 `await`；若部署未配置 SMTP，`transporter.sendMail` 会 reject → 回滚 → 500，token 不会被返回。因此该漏洞在“密码重置功能真正可用”的部署上成立。
- **置信度**：**高（代码路径）/ 中（可利用性依赖 SMTP）**。
- **修复**：任何 account 流程都只返回精简 DTO（`{ status: 'ok' }`），并在序列化前 `delete user.credential / tempToken / tokenExpiry`（可复用 `enterprise/controllers/user.controller.ts:47-51` 的写法）。

---

### F3 — 未认证读取解密后的 SSO 配置（含 clientSecret）

- **位置（sink）**：`packages/server/src/enterprise/controllers/login-method.controller.ts:91`（解密循环 `:88-89`，查询 `:86`）
- **入口**：`GET /api/v1/loginmethod?organizationId=<uuid>`；路由 `packages/server/src/enterprise/routes/login-method.route.ts:8` **没有** `checkPermission`（对比同文件 `:12-16` 的 POST/PUT/test 都有 `sso:manage`）；白名单 `constants.ts:39`
- **成因（源码证据）**：
  - `:86` `readLoginMethodByOrganizationId(query.organizationId, ...)` —— `organizationId` 直接来自 query；
  - `services/login-method.service.ts:50-57` 只校验 organization 存在，不校验调用者归属（该路由也没有 `req.user`）；
  - `:88-89` 对每条记录 `JSON.parse(await decrypt(method.config))`；
  - `:91` `loginMethodConfig.providers = loginMethod`，随后 `res.status(200).json(loginMethodConfig)` 返回。
  - 不传 `organizationId` 时退化为 `organizationId IS NULL` 的默认 SSO 配置，同样被解密返回。
- **影响**：未认证泄露 Azure/Google/Auth0/GitHub 的 clientID/clientSecret/tenant 等，可用于伪造 IdP 流程、接管账号。需要目标 organization UUID（可利用性中等，但授权缺失是确定的）。
- **置信度**：**高**。
- **修复**：GET 也要认证 + `sso:manage`（或校验 `query.organizationId === req.user.activeOrganizationId`），并对 `clientSecret` 脱敏；该前缀不应在白名单中。

---

### F4 — 私有 chatflow 的完整 flowData 可从公共端点读取

- **位置（sink）**：`packages/server/src/services/chatflows/index.ts:427`
- **入口**：`GET /api/v1/public-chatbotConfig/:id` → `packages/server/src/routes/public-chatbots/index.ts:8`、`controllers/chatflows/index.ts:232-241`；白名单 `constants.ts:10`
- **成因（源码证据）**：
  - `getSinglePublicChatbotConfig`（`:412-439`）只按 id 取 `ChatFlow`，**没有 `isPublic` 判断**；
  - 对比同文件 `getSinglePublicChatflow`（`:385-396`）明确有 `if (dbResponse && dbResponse.isPublic)`；
  - `uploadsConfig` 来自 `utilGetUploadsConfig`，该函数**总是返回对象**（`packages/server/src/utils/getUploadsConfig.ts:30-78`），因此 `:424` 的条件恒真；
  - `:427` `return { ...parsedConfig, uploads: uploadsConfig, flowData: dbResponse.flowData }` —— 私有 flow 的完整节点图被返回。
- **影响**：未认证泄露私有 chatflow 的系统提示词、节点输入（内部 URL、headers、工具代码、模型参数）与全部流程结构；`flowData` 中可能含明文密钥类配置。
- **置信度**：**高**。
- **修复**：`isPublic !== true` 时返回 404/401；公共响应中禁止包含 `flowData`。

---

### F5 — 未认证导出任意 chatflow 的 Leads（PII）

- **位置（sink）**：`packages/server/src/services/leads/index.ts:12`
- **入口**：`GET /api/v1/leads/:chatflowId` → `packages/server/src/routes/leads/index.ts:9`、`controllers/leads/index.ts:14-15`；白名单 `constants.ts:20`
- **成因（源码证据）**：controller 直接 `const chatflowid = req.params.id`，service 执行 `Lead.find({ where: { chatflowid } })`（`:12-16`），无 workspace/org 归属校验、无 `isPublic` 校验，返回 `Lead` 全字段（`packages/server/src/database/entities/Lead.ts:10-26`：name/email/phone/chatId）。
- **影响**：未认证批量导出线索 PII，跨租户数据泄露。
- **置信度**：**高**。
- **修复**：列表接口要求认证并按 `req.user.activeWorkspaceId` 过滤；公共面只保留 `POST /leads`。

---

### F6 — 注册接口可用客户端提供的 organization id 加入他人组织并获得 OWNER

- **位置（决策点/sink）**：`packages/server/src/enterprise/services/account.service.ts:211`（后续 `:215`、`:219`、`:242-245`）
- **入口**：`POST /api/v1/account/register` → `packages/server/src/enterprise/routes/account.route.ts:9`、`account.controller.ts:11`；白名单 `constants.ts:34`
- **成因（源码证据）**：
  - `initializeAccountDTO`（`:60-68`）只补齐缺失字段，**不清理调用方传入的 `organization`/`workspace`/`organizationUser`**；
  - `:211` `if (!data.organization.id) { ... createNewOrganization ... }` —— 只要请求体带 `organization.id`，服务端创建分支被跳过，后续全部使用攻击者给的 org id；
  - `OPEN_SOURCE` 分支 `:115` / `ENTERPRISE` 无 token 分支 `:199` 固定取 `GeneralRole.OWNER`；
  - `:215` `data.organizationUser.organizationId = data.organization.id`；`:219` `data.workspace.organizationId = data.organization.id`；
  - `:242-245` `saveOrganization`（对已存在 org 做 UPDATE）与 `saveOrganizationUser`（INSERT `(victimOrgId, attackerUserId, OWNER roleId)`）。
  - 之后用攻击者自己的账号 `POST /api/v1/auth/login` 登录，`passport/index.ts:145-170` 取 `organizationUser.organizationId` 作为 `activeOrganizationId`，并因 OWNER 角色得到 `isOrganizationAdmin: true`。
- **影响**：跨租户提权（在受害组织内获得 OWNER 成员关系），再叠加 F13 即可读写该组织的 chatflows/credentials/users。附带把受害组织 `name` 改为默认组织名（破坏性）。
- **前提/未验证点**：需要知道受害组织的 UUID（org id 不直接被白名单端点泄露）。若传入不存在的 org id，`organization.createdBy` 非空约束会导致 500。
- **置信度**：**高（授权缺陷确定）/ 中（需要 org UUID）**。
- **修复**：注册流程忽略客户端传入的 org/workspace/membership id；只允许创建全新组织，或通过服务端签发的一次性邀请 token 反查组织与角色。

---

### F7 — `importChatflows` 原始 SQL 拼接（SQL 注入）

- **位置（sink）**：`packages/server/src/services/chatflows/index.ts:322`（拼接 `:316`）
- **入口**：`POST /api/v1/chatflows/importchatflows` → `packages/server/src/routes/chatflows/index.ts:8`、`controllers/chatflows/index.ts:154,171`（需认证；权限 `chatflows:import`，但见 F13）
- **成因（源码证据）**：
  ```ts
  316: ids += `'${newChatflow.id}'`
  322: const selectResponse = await repository.createQueryBuilder('cf').select('cf.id').where(`cf.id IN ${ids}`).getMany()
  ```
  `newChatflow.id` 来自 `req.body.Chatflows`（未校验 UUID）。对照同仓 `services/tools/index.ts:94`、`services/variables/index.ts:92` 都有 `uuid.validate`，说明这是遗漏。
- **影响**：任意已认证主体（含任意 API key）可对应用数据库做盲注，跨 workspace 取数。
- **置信度**：**高**。
- **修复**：`where('cf.id IN (:...ids)', { ids })` 参数化，或先 `uuid.validate` 再拼接。

---

### F8 — CustomMCP 的 `Function()` 求值 → 服务端 RCE（任意 API key 可打）

- **位置（sink）**：`packages/components/nodes/tools/MCP/CustomMCP/CustomMCP.ts:225`
- **入口**：`POST /api/v1/node-load-method/customMCP` → `packages/server/src/routes/node-load-methods/index.ts:5` → `controllers/nodes/index.ts:71-73` → `services/nodes/index.ts:94-100`（需认证；不在白名单）
- **成因（源码证据）**：
  - `services/nodes/index.ts:94` `const nodeData: INodeData = requestBody` —— **整个请求体**成为节点数据；`:98` `const methodName = nodeData.loadMethod || ''`；`:100` 直接 `nodeInstance.loadMethods[methodName].call(nodeInstance, nodeData, ...)`；
  - `CustomMCP.ts:79-81` `listActions` → `getTools(nodeData)`；
  - `:118` `const mcpServerConfig = nodeData.inputs?.mcpServerConfig as string`；
  - `:138-139` 变量替换后进入 `convertToValidJSONString`；
  - `:225` `const jsObject = Function('return ' + inputString)()` —— 在服务进程全局作用域执行攻击者字符串，无 `vm`、无超时、无沙箱。
  - 另外 `serverParams.command` 会经 `MCP/core.ts:47` `StdioClientTransport` 最终 `spawn`，构成第二条命令执行面。
- **影响**：任意已认证用户（API key 无 scope，见 F13/F26）→ 以服务进程身份任意代码执行，无需预先存在任何 flow。
- **置信度**：**高**。
- **修复**：用 `JSON.parse`（或 JSON 修复器）+ schema 校验替代 `Function`；`mcpServerConfig` 的 `command/args/env` 改为管理员白名单；校验 `body.inputs` 的键属于节点声明的输入，且 `loadMethod` 是 `loadMethods` 的 own property。

---

### F9 — CustomTool 的 `new Function` 求值 `customToolSchema`

- **位置（sink）**：`packages/components/nodes/tools/CustomTool/CustomTool.ts:122`
- **成因（源码证据）**：`:100` 读取隐藏输入 `customToolSchema`；`:121-123` `new Function('z', \`return ${customToolSchema}\`)` 并立即执行。同一节点在 `:115` 已使用安全的 `convertSchemaToZod(tool.schema)`，说明该 eval 并非必要。
- **入口/可达性**：flow 作者可直接写入（低代码平台的“设计内 RCE”）；未认证 `POST /api/v1/prediction/:id` 在 flow 属主为该参数开启 API override、或输入使用 `$flow.*` 模板（见 F12）时可达。
- **影响**：服务端任意 JS 执行。
- **置信度**：**高（sink）/ 中（未认证可达性依赖 flow 配置）**。
- **修复**：删除 eval，复用 `convertSchemaToZod`；若必须支持 Zod 源码，放入 NodeVM 且只注入 `z`。

---

### F10 — StructuredOutputParserAdvanced 的 `new Function` 求值 `exampleJson`

- **位置（sink）**：`packages/components/nodes/outputparsers/StructuredOutputParserAdvanced/StructuredOutputParserAdvanced.ts:60`
- **成因（源码证据）**：`:57` `const schemaString = nodeData.inputs?.exampleJson`；`:60` `new Function('z', \`return ${schemaString}\`)`；`:61` 执行。运行在服务进程，无沙箱。
- **入口/可达性**：与 F9 相同（`/api/v1/prediction/:id`、`/api/v1/vector/upsert/:id`，未认证或认证）。
- **影响**：服务端任意 JS 执行。
- **置信度**：**高（sink）/ 中（未认证可达性依赖覆盖配置）**。
- **修复**：改为 JSON-schema 对象 + 白名单转换器，或沙箱执行。

---

### F11 — Supabase 向量库把 `supabaseRPCFilter` 拼进函数体

- **位置（sink）**：`packages/components/nodes/vectorstores/Supabase/Supabase.ts:237`（拼接 `:236`）
- **成因（源码证据）**：
  ```ts
  236: const funcString = `return rpc.${supabaseRPCFilter};`
  237: const funcFilter = new Function('rpc', funcString)
  ```
  `supabaseRPCFilter` 是节点输入（`:217`，`:83-94`）。表达式语法可越出 `rpc.<call>` 触达全局对象（如 `process`）。
- **入口**：`POST /api/v1/vector/upsert/:id`（白名单 `constants.ts:13`）或 `/api/v1/prediction/:id`，在参数允许覆盖时可被请求体控制；flow 作者可直接写入。
- **影响**：服务端 JS 执行。
- **置信度**：**中高**。
- **修复**：改为结构化过滤描述（如 `[{method:'filter', args:[...]}]`）+ 固定 switch 分发，禁止拼接函数体。

---

### F12 — `overrideConfig` 的 `$flow.*` 无门禁注入与 `FILE-STORAGE::` 白名单绕过

- **位置**：`packages/server/src/utils/index.ts:570`（spread），相关：`:927-933`、`:1149`
- **入口**：`POST /api/v1/prediction/:id`、`POST /api/v1/vector/upsert/:id`（chatflow 未绑定 apikey 时未认证）
- **成因（源码证据）**：
  - `packages/server/src/utils/buildChatflow.ts:901` `const incomingInput: IncomingInput = req.body || {}`；`:479-486` 把 `...incomingInput.overrideConfig` 展开进 `flowConfig`；
  - `utils/index.ts:565-571` 再次 `...overrideConfig` 展开进 `flowData`；
  - `$flow.*` 解析 `:927-933` 从 `flowConfig` 取任意键——**不受** `isParameterEnabled` / `variableOverrides` 限制（对比 `$vars.*` 的保护 `:918-925`）；
  - `replaceInputsWithConfig` 中 `:1149`：只要字符串值**包含** `'FILE-STORAGE::'` 就跳过 `isParameterEnabled` 检查（注释 “pass”），随后 `:1187` `inputsObj[config] = paramValue` 生效。
- **影响**：绕过 flow 属主设置的“API 覆盖参数”白名单——未认证调用者可向任何使用 `$flow.*` 模板的输入注入任意字符串，并可覆盖未授权的输入；`chatId/sessionId/chatflowid` 等键还可被同名覆盖（会话混淆）。
- **置信度**：**高（门禁缺陷）/ 中（需 flow 使用 `$flow.*` 或含 `FILE-STORAGE::` 的覆盖才能形成实际危害）**。
- **修复**：`overrideConfig` 只允许固定键（`analytics`/`vars`/已启用参数）；`$flow` 解析套用同一参数门禁；对 `hidden: true` 与 `type: 'code'` 的输入禁止覆盖。

---

### F13 — RBAC 对全部已登录主体短路（`isApiKeyValidated` 恒为 true）

- **位置（sink）**：`packages/server/src/enterprise/rbac/PermissionCheck.ts:10`（`checkAnyPermission` 同 `:29`）
- **成因（源码证据）**：
  ```ts
   10: if (user.isApiKeyValidated || user.isOrganizationAdmin) {
   11:     return next()   // permissions 数组不再参与判断
  ```
  而该字段在人工登录路径被硬编码为 `true`：
  - `packages/server/src/enterprise/middleware/passport/index.ts:167`（密码登录）
  - `packages/server/src/enterprise/sso/SSOBase.ts:135`（任意 SSO）
  - `packages/server/src/enterprise/controllers/workspace.controller.ts:132`（切换工作区）
  - 合法赋值只有 API key 分支 `packages/server/src/index.ts:254`，且该分支同时给 `permissions = OWNER 角色权限`（`:245`）与 `isOrganizationAdmin: true`（`:251`）。
- **影响**：`Permissions` 中定义的全部权限（用户管理、SSO 配置、API key 管理、工作区管理、删除 flow……）对任何登录用户都不再生效；API key 等价于组织管理员。整个系统的权限模型实际为“登录即管理员”。
- **置信度**：**高**。
- **修复**：密码/SSO/切换工作区路径改为 `isApiKeyValidated: false`（或删除该字段）；API key 映射为带 scope 的机器主体；`isOrganizationAdmin` 不应短路全部权限。

---

### F14 — 未认证附件上传且无体积限制

- **位置（sink）**：`packages/server/src/routes/attachments/index.ts:8`
- **成因（源码证据）**：路由无中间件；全局门禁因白名单 `constants.ts:25` 直接放行（`index.ts:196-199`）。`packages/server/src/utils/createAttachment.ts:29-50` 只校验 `chatflowId/chatId` 为 UUID 且 chatflow 存在，**不校验 `isPublic`、不校验 uploads 是否启用**；`:122-130` 写入存储；`:168-177` 调用 fileLoader 解析并把内容返回。`getMulterStorage()` 本地分支 `multer({ dest: getUploadPath() })`（`packages/server/src/utils/index.ts:1862`）没有 `limits`，`FLOWISE_FILE_SIZE_LIMIT` 只作用于 `express.json/urlencoded`（`index.ts:145-147`），对 multipart 无效。
- **影响**：未认证向服务器磁盘写入任意大小/任意类型文件（磁盘打满/配额消耗），并把服务端文档解析器暴露给匿名输入。
- **置信度**：**高**。
- **修复**：要求 `isPublic` 与启用的上传配置；`multer` 加 `limits`；对匿名上传加限速与配额。

---

### F15 — 未认证读写任意 chatflow 的反馈

- **位置（sink）**：`packages/server/src/utils/getChatMessageFeedback.ts:26`（读）；`packages/server/src/utils/updateChatMessageFeedback.ts:17`（写）
- **入口**：`GET/PUT /api/v1/feedback/:id` → `packages/server/src/routes/feedback/index.ts:9,12`；白名单 `constants.ts:19`
- **成因（源码证据）**：GET 仅按 `chatflowid`（+ 可选 chatId/日期）查询，无归属/isPublic 校验（`:26-35`）；PUT 执行 `update({ id }, chatMessageFeedback)`，`chatMessageFeedback` 为**整个请求体**（`controllers/feedback/index.ts:58`），`services/feedback/validation.ts:89-127` 只校验存在性与一致性，不校验归属、不做字段白名单。
- **影响**：未认证读取用户评论（可能含 PII）；已知 feedback id 时可未认证篡改任意反馈（mass assignment）。
- **置信度**：**高**。
- **修复**：两个 handler 都要求认证并按 workspace 过滤；PUT 只允许 `rating/content` 等固定字段。

---

### F16 — 未认证的 NVIDIA NIM 容器管理面

- **位置（sink）**：`packages/server/src/controllers/nvidia-nim/index.ts:64`（`startContainer`；另 `:47` pull、`:131` stop）
- **入口**：`/api/v1/nvidia-nim/*` → `packages/server/src/routes/nvidia-nim/index.ts:6-14`；白名单 `constants.ts:27`
- **成因（源码证据）**：整个前缀在白名单中，router 无中间件。`startContainer` 把 body 的 `imageTag/apiKey/hostPort` 直接交给 `NimContainerManager.startContainer`（`:64`）；该依赖通过本机容器运行时创建容器并映射 hostPort（`node_modules/flowise-nim-container-manager/src/NimContainerManager.js:558-640`）；`stopContainer` 按任意 `containerId` 停止容器（`:131`）。
- **影响**：未认证操作宿主机容器运行时：拉取/启动镜像、占用任意宿主端口、停止任意容器（DoS/横向）；依赖该可选集成已部署且容器运行时可达。
- **置信度**：**高（无认证事实）/ 中（实际危害依赖部署）**。
- **修复**：移出白名单并要求管理员权限；限制镜像来源与端口；默认禁用。

---

### F17 — 凭据接口跨工作区 IDOR（返回解密明文）

- **位置（sink）**：`packages/server/src/services/credentials/index.ts:125`
- **入口**：`GET /api/v1/credentials/:id` → `packages/server/src/routes/credentials/index.ts:11`、`controllers/credentials/index.ts:55`（需认证）
- **成因（源码证据）**：`findOneBy({ id: credentialId })`（`:125-127`）不按 workspace 过滤；`:132` 解密 `encryptedData`；`:137-141` 返回 `plainDataObj` 并 `omit(encryptedData)`。`workspaceId` 参数仅用于设置 `shared` 标志（`:143-151`）。`updateCredential`（`:166`）与删除同样只按 id。
- **影响**：任意已认证用户/API key 读取、覆盖、删除其他工作区的凭据（模型 API key、数据库口令等）。
- **置信度**：**高**（需目标 UUID）。
- **修复**：所有凭据查询加 `workspaceId` 过滤（或显式共享校验），不匹配返回 403。

---

### F18 — chatflows 等资源按 id 直取，缺少工作区校验（横向 IDOR）

- **位置（sink）**：`packages/server/src/services/chatflows/index.ts:220`
- **入口**：`GET/PUT/DELETE /api/v1/chatflows/:id` → `packages/server/src/routes/chatflows/index.ts:12-16`（需认证）
- **成因（源码证据）**：`getChatflowById` 执行 `findOneBy({ id })`（`:217-223`）返回完整实体（含 `flowData`）；`updateChatflow`（`:372-374`）、`deleteChatflow`（`:100`）同样只按 id。同模式的还有：
  - tools：`services/tools/index.ts:60,75,38`
  - variables：`services/variables/index.ts:63,37`
  - datasets：`services/dataset/index.ts:38,197,216`
  - evaluations：`services/evaluations/index.ts:416,340`
  - chat-messages 删除：`controllers/chat-messages/index.ts:163,273-292`（未传 `activeWorkspaceId`，导致 `utils/getChatMessage.ts:54-60` 的校验不生效）
- **影响**：跨工作区读取/篡改/删除流程、变量（常含密钥）、数据集与评测结果。
- **置信度**：**高**。
- **修复**：所有 by-id 查询统一加 `workspaceId` 条件；删除使用 `{ id, workspaceId }` 复合条件。

---

### F19 — Organization 路由无授权中间件，可按 id 读取/修改任意组织

- **位置（sink）**：`packages/server/src/enterprise/controllers/organization.controller.ts:52`
- **入口**：`GET/PUT /api/v1/organization` → `packages/server/src/enterprise/routes/organization.route.ts:7,11`；路由挂载处 `packages/server/src/routes/index.ts:129` 也没有 `checkFeatureByPlan`
- **成因（源码证据）**：`update()` 直接 `updateOrganization(req.body)`（`:52`）；`services/organization.service.ts:94-107` 只校验目标 org 存在、`updatedBy` 是真实用户，**不校验调用者属于该 org**，也不限制可改字段（`customerId/subscriptionId`）。`read()`（`:22-46`）可按 id/name 返回任意组织（含计费标识）。
- **影响**：任意登录用户读取/篡改任意组织（改名、改绑 customerId/subscriptionId），跨租户篡改与计费/套餐操纵。
- **置信度**：**高**。
- **修复**：强制使用 `req.user.activeOrganizationId`；更新要求 `isOrganizationAdmin`；字段白名单；router 上补权限中间件。

---

### F20 — JWT / session / token 加密密钥硬编码兜底

- **位置**：`packages/server/src/enterprise/middleware/passport/index.ts:32`
- **成因（源码证据）**：`:32` `JWT_AUTH_TOKEN_SECRET ?? 'auth_token'`；`:33` refresh 兜底 `'refresh_token'`；`:45` `EXPRESS_SESSION_SECRET || 'flowise'`；`packages/server/src/enterprise/utils/tempTokenUtils.ts:33,52` token-meta 加密密钥兜底 `'Secre$t'`。
- **影响**：默认部署下 token/session 由公开常量保护。已确认的缓解：JWT 校验还要求存在服务端 session user（`passport/AuthStrategy.ts:30-37`），因此不能仅靠伪造 JWT 通过 `verifyToken`；但该兜底仍是严重的密钥管理缺陷，并可能被其他缺陷组合利用。
- **置信度**：**中**。
- **修复**：缺少环境变量时拒绝启动或生成并持久化随机密钥；移除硬编码兜底并轮换。

---

### F21 — bcrypt 默认 cost = 5

- **位置**：`packages/server/src/enterprise/services/account.service.ts:559`
- **成因（源码证据）**：`bcrypt.genSaltSync(parseInt(process.env.PASSWORD_SALT_HASH_ROUNDS || '5'))`；同样出现在 `enterprise/utils/encryption.util.ts:6`、`enterprise/services/user.service.ts:158`。
- **影响**：口令哈希强度远低于现行建议（≥10/12），配合 F2 的哈希泄露可快速离线爆破。
- **置信度**：**高**。
- **修复**：默认 12 轮，旧哈希在下次登录时重算。

---

### F22 — `fetch-links`（及 loader/tool 节点）SSRF

- **位置（sink）**：`packages/server/src/services/fetch-links/index.ts:17`
- **入口**：`GET /api/v1/fetch-links?url=...` → `packages/server/src/routes/fetch-links/index.ts:6`（需认证）
- **成因（源码证据）**：controller 传 `req.query.url`（`controllers/fetch-links/index.ts:21`），service 仅 `decodeURIComponent`（`:8`）后调用 `webCrawl/xmlScrape`（`:17`），底层 `axios.get(url)` / `fetch(url)`（`packages/components/src/utils.ts:326,421`）无任何主机/协议校验；全树不存在 `isValidURL/isAllowedURL` 或私网黑名单。类似 sink：document-store loader 配置（`services/documentstore/index.ts:549-564`）、工具节点 `RequestsGet/core.ts:35-41`（可从 `/api/v1/prediction/:id` 触达）。
- **影响**：认证 SSRF——内网端口探测、云元数据（169.254.169.254）、读取内网 HTTP 服务。
- **置信度**：**高（sink）/ 中（带外影响未验证）**。
- **修复**：仅允许 http/https；解析后拒绝 loopback/私网/link-local/元数据地址；禁止或逐跳校验重定向；出站流量走白名单代理。

---

### F23 — 创建 chatflow 时客户端可控制 `id`，导致存储路径穿越与任意文件写

- **位置（sink）**：`packages/server/src/controllers/chatflows/index.ts:136`
- **入口**：`POST /api/v1/chatflows`（需认证，权限 `chatflows:create`）
- **成因（源码证据）**：
  - `:136` `Object.assign(newChatFlow, body)` —— `body.id` 未清除、未校验 UUID；
  - `services/chatflows/index.ts:246-264`：当 flow 含 base64 文件时先保存实体，再用 `step1Results.id` 调 `updateFlowDataWithFilePaths`；
  - `utils/fileRepository.ts:89` → `addBase64FilesToStorage(file, chatflowid, ...)`；
  - `storageUtils.ts:90-102`：`path.join(getStoragePath(), orgId, chatflowid)` → `mkdirSync(recursive)` → `writeFileSync`（内容为攻击者 base64）。
- **影响**：在 SQLite/部分 MySQL 部署上（uuid 主键列接受任意字符串）可任意目录创建 + 任意内容写文件（如 `~/.ssh/authorized_keys`），升级为宿主机控制；严格 PostgreSQL 下写入失败。
- **置信度**：**中高**（代码路径确定，可利用性依赖 DB 方言；TypeORM 保留客户端 id 的行为未在运行实例上验证）。
- **修复**：服务端生成或校验 chatflow id；`addBase64FilesToStorage` 对路径分量做 UUID 校验/净化并做 `path.resolve` 包含性断言。

---

### F24 — Document Store loader 配置原样成为本地路径（认证任意文件读）

- **位置（sink）**：`packages/server/src/services/documentstore/index.ts:554`（动态实例化 `:549`、执行 `:564`）
- **入口**：`POST /api/v1/document-store/loader/preview`、`/loader/process/:loaderId` → `packages/server/src/routes/documentstore/index.ts:41,45`（需认证，`documentStores:preview-process`）
- **成因（源码证据）**：`data.loaderId` 决定动态 import 的节点（`:549`），`data.loaderConfig` 原样展开为节点输入（`:554`）。本地 loader 如 `Folder`（`nodes/documentloaders/Folder/Folder.ts:118,131`）、`UnstructuredFile`（`nodes/documentloaders/Unstructured/UnstructuredFile.ts:455,560`）直接读取 `folderPath/filePath`，结果 chunk 返回给调用方；`_normalizeFilePaths`（`:574-625`）只处理 `FILE-STORAGE::`，`isPathTraversal` 从未在此调用。
- **影响**：认证用户任意读取服务器文件（`/etc/passwd`、应用 `.env` 等）。与 F12 组合时，未认证调用者也可能覆盖 `folderPath`（若属主允许该参数/使用 `$flow`）。
- **置信度**：**中高**。
- **修复**：路径限制在允许根目录（`path.resolve` + `root + path.sep`）；loaderId 白名单；preview 也校验 storeId 归属。

---

### F25 — ReadFile/WriteFile 工具的 NodeFileStore 无根目录约束

- **位置（sink）**：`packages/components/nodes/tools/ReadFile/ReadFile.ts:81`（WriteFile 对应 `:82`）
- **成因（源码证据）**：`:46` `basePath ? new NodeFileStore(basePath) : new NodeFileStore()`；`:81` `this.store.readFile(file_path)`。langchain 的 `NodeFileStore` 直接 `join(basePath, path)` 读/写，无 `resolve`/包含性检查；`file_path` 由 LLM 生成，可被 prompt injection 影响；无 basePath 时基目录相对于 `process.cwd()`。
- **影响**：在暴露这些工具的 chatflow 中，通过 prompt injection 实现服务端任意文件读/写。
- **置信度**：**中**（依赖 flow 配置与模型行为）。
- **修复**：自定义 store：`resolve+realpath` 后断言仍在允许根目录内，拒绝绝对路径与符号链接；默认目录放在 `os.tmpdir()` 下。

---

### F26 — API Key 明文入库且列表接口回显明文

- **位置**：`packages/server/src/database/entities/ApiKey.ts:10`
- **成因（源码证据）**：`apiKey` 列为明文（`:9-10`），`apiSecret` 才存哈希（`:12-13`）；`services/apikey/index.ts:49-54` 创建时把明文写库；`getAllApiKeys` 返回完整实体，`GET /api/v1/apikey`（`routes/apikey/index.ts:11`）即回显明文 key。`utils/validateKey.ts:40-41` 还会全表载入并用 `===` 比较明文。
- **影响**：只读数据库泄露或任意已登录用户（F13 使低权限成员可见）即可拿到可用 key；key 又等价于管理员（F13），形成完整租户接管链。
- **置信度**：**中**。
- **修复**：只存哈希/前缀，明文仅在创建时返回一次；使用定长摘要的定时安全比较；为 key 增加 scope 与过期时间。

---

### F27 — `account/verify` 不校验 token 过期，并回显凭据哈希

- **位置**：`packages/server/src/enterprise/services/account.service.ts:483`
- **入口**：`POST /api/v1/account/verify`（白名单 `constants.ts:33`）
- **成因（源码证据）**：`:489-490` 只校验 `tempToken` 存在且匹配；**没有**读取 `user.tokenExpiry`（对比 `:187-189` 的 ENTERPRISE 注册分支有 `if (today > tokenExpiry)`）；`:493-496` 清空 token、无条件 `status = ACTIVE`；`:505` 返回整个 `data`（含 `credential`）。
- **影响**：过期邀请/验证 token 永久有效（旧链接泄露即可激活账号），并泄露 bcrypt 哈希。
- **置信度**：**高**。
- **修复**：校验 `tokenExpiry` 与状态机（仅 `INVITED/UNVERIFIED` 可激活），返回精简 DTO，原子化失效 token。

---

## 3. 已排除的“疑似”问题（避免误报）

| 候选 | 结论与证据 |
|---|---|
| `fileName` 路径穿越（F1 同函数） | `sanitize-filename@1.6.3` 会剥离 `/ \` 等字符，`'../..'` 被净化为空、`'../../etc/passwd'` 变成 `'....etcpasswd'`；`fileName` 本身不可穿越。真正的缺陷在未净化的 `chatId` 与无校验的 fallback。 |
| `getChatMessageFeedback` 排序注入 | `order.createdDate` 用 `sortOrder === 'DESC' ? 'DESC' : 'ASC'` 三元白名单（`getChatMessageFeedback.ts:34`），安全。 |
| `executions` / `getChatMessage` / `upsert-history` / `documentstore` 列表查询 | 均为 `.andWhere('x = :param')` 参数化或 `order` 方向白名单，安全。 |
| `importTools` / `importVariables` 的同款字符串拼接 | 循环内先 `uuid.validate(data.id)`（`services/tools/index.ts:94`、`services/variables/index.ts:92`），不可注入。 |
| `export-import` zip-slip | 全流程为 JSON 结构，无解包库调用（全仓 grep 无 `adm-zip/JSZip/yauzl/unzipper`），不存在。 |
| `node-icons` / `components-credentials-icon` | 先 `hasOwnProperty` 命中组件池，再用组件定义中的静态图标路径 `sendFile`，`req.params.name` 无法变成路径。 |
| `attachments` 路径穿越 | `createAttachment` 有 `isValidUUID` + `isPathTraversal` 双重校验，写入走已净化的 `addArrayFilesToStorage`，路径安全（问题在未认证与无体积限制，见 F14）。 |
| `getFileFromStorage` 本地分支 | 所有路径分量都经 `_sanitizeFilename`，无法穿越。 |
| `verify/apikey/:apikey` | 仅返回 `'OK'`/401，不回显数据；是低危 key 存在性 oracle。 |
| `public-executions/:id` | 强制 `isPublic: true` 查询（`services/executions/index.ts:49`），安全。 |
| `public-chatflows/:id` | 有 `isPublic` 校验（`services/chatflows/index.ts:392-396`）。 |
| `metrics`、`settings`、`version`、`ping`、`pricing`、`user/test` | 仅信息暴露/指纹，低危，未计入 findings（`metrics` 仅在 `ENABLE_METRICS=true` 时挂载）。 |
| JWT `alg` 混淆 | `jsonwebtoken@9` + 字符串 `secretOrKey` 默认限定 HMAC 算法，且校验还要求 session user（`AuthStrategy.ts:30-37`）；未发现 `none`/RS 混淆。 |
| js-yaml 反序列化 | 安装版本 4.1.0，默认 schema 不支持 `!!js/function`。 |
| 原型污染 | 未使用 `lodash.merge/set/defaultsDeep`；`Object.assign` 仅局部改写临时对象，不污染 `Object.prototype`。 |

---

## 4. 依赖与元数据审查（简要）

- `package.json` 的 `pnpm.overrides`（第 65-80 行）已把 `axios→1.7.9`、`body-parser→2.0.2`、`braces→3.0.3`、`cross-spawn→7.0.6`、`glob-parent→6.0.2`、`json5→2.2.3`、`path-to-regexp→0.1.12`、`semver→7.7.1`、`set-value→4.1.0`、`webpack-dev-middleware→7.4.2` 等常见传递依赖钉在修复版本，说明作者做过一轮依赖治理。
- 已安装关键版本：`axios 1.7.9`、`jsonwebtoken 9.0.2`、`js-yaml 4.1.0`、`multer 1.4.5-lts.1`、`ws 8.18.0`、`pdfjs-dist 3.11.174`、`pdf-parse 1.1.1`（内置 pdf.js v1.10.100）、`@flowiseai/nodevm 3.9.25`、`langchain 0.3.6`。
- **待核实（未计入 findings）**：
  1. `pdfjs-dist 3.11.174` / `pdf-parse` 内置的旧版 pdf.js 在解析恶意 PDF 时存在已知的沙箱逃逸类风险；`legacyBuild` 由 flow 的 `chatbotConfig.fullFileUpload.pdfFile.legacyBuild` 控制（`utils/createAttachment.ts:78-98`）。未联网无法确认具体 CVE 影响范围，且 Node 环境下的可利用性未验证。
  2. `@flowiseai/nodevm 3.9.25` 是定制 fork；其沙箱在注入宿主对象（`$tools`、`$flow`）后是否存在公开逃逸链未验证，故只把“自定义 JS 在沙箱内执行”记为设计风险，不宣称进程级 RCE。
  3. `multer 1.4.5-lts.1` 存在历史 DoS 类问题，且本仓库未设置 `limits`（见 F14），属叠加风险。
  4. 未审计 `packages/ui`（React 前端）与 `packages/api-documentation`。

---

## 5. 待核实 / 未纳入 findings 的观察

1. **`/api/v1/prediction/:id` 不校验 `isPublic`**：`controllers/predictions/index.ts:35-40` 只查存在性；`utils/validateKey.ts:12-13` 在 `chatflow.apikeyid` 为空时直接 `return true`。这与“未绑定 API key 即公开”的产品设计一致，故未单列为漏洞，但它是 F9/F10/F11/F12 的未认证放大器。
2. **refresh token 90 天且无轮换/吊销**（`passport/index.ts:359-361`、`account.controller.ts:111-135`）：登出/改密不失效既有 refresh token，属会话管理弱点。
3. **登录/忘记密码无限速**（`account.service.ts:448-459,514-515`）：可口令爆破与用户枚举（404/401 差异）。
4. **S3 对象 key 直接拼入临时目录**（`nodes/documentloaders/S3File/S3File.ts:520-548,583`）：可写桶的攻击者可造成临时目录外的写入/递归删除，未验证端到端。
5. **`/api/v1/metrics` 未认证**（`metrics/Prometheus.ts:120`）：仅 `ENABLE_METRICS=true` 时暴露请求路径/状态码等指标。
6. **`GET /api/v1/chatflows/apikey/:apikey` 跨租户**（`services/chatflows/index.ts:199-204`）：以任意合法 API key 可列出所有 `apikeyid IS NULL` 的 chatflow（含 flowData），无 workspace 过滤；因需要 key 且与“公开 flow”语义重叠，未单列为高危，但建议一并修复。
7. **`PUT /api/v1/workspaceuser` 可改任意成员角色**（`services/workspace-user.service.ts:330-350`，controller 不校验 `req.user.activeWorkspaceId`）：与 F13 组合可自助提权为 workspace OWNER，属 F13/F19 的同类授权缺失，建议按同一批次修复。
8. **`GET /api/v1/user?id=|email=`**（`controllers/user.controller.ts:29-33`）任意用户可读（已删 credential），属横向 IDOR。

---

## 6. 修复优先级建议

**P0（立即）**
1. F1：修复 `streamStorageFile` 的 fallback 路径穿越（未认证拖库/删库）。
2. F2：`forgot-password` 只返回状态，不回显 token/hash。
3. F8：移除 `CustomMCP.ts:225` 的 `Function`，限制 MCP config 的 command/args/env。
4. F13：修正 `isApiKeyValidated` 赋值与 API key 权限模型。
5. F3/F4/F5：收敛未认证数据泄露端点（loginmethod / public-chatbotConfig / leads）。

**P1（本迭代）**
6. F6/F19：注册与 organization/user/workspace 管理的租户边界校验。
7. F7：`importChatflows` 参数化。
8. F14/F15/F16：未认证上传与反馈、nvidia-nim 移出白名单。
9. F17/F18：所有 by-id 服务加 workspace 过滤。
10. F9/F10/F11/F12：去 eval 化 + `overrideConfig` 键白名单。

**P2（加固）**
11. F20/F21/F26/F27：密钥与口令策略、API key 存储、token 过期语义。
12. F22/F23/F24/F25：出站 URL 策略、写入/读取路径的 `resolve` 包含性校验。
13. 依赖与沙箱：收紧 `@flowiseai/nodevm` 注入对象、升级 pdf.js 解析链、给 multer 加 `limits`。

---

## 7. 附录：复核要点（不依赖运行目标服务）

- **F1**：阅读 `packages/components/src/storageUtils.ts:734,843-873`，用本机 `node -e` 计算 `path.join(storage, org, cf, '../..', 'database.sqlite')` 与 `path.join(storage, cf, '../..', 'database.sqlite')`，即可看到主路径通过检查、fallback 落在 storage 上一级；再对照 `DataSource.ts:17-26` 与 `utils/index.ts:1488-1494` 确认该目录下正是数据库与密钥。
- **F2/F27**：对照 `account.service.ts:508-537 / 483-505` 与 `account.controller.ts:62,42`，确认返回的是整个 `User` 实体；`user.entity.ts:27-31` 无 `select:false`。
- **F3**：`login-method.controller.ts:63-99` 与 `login-method.service.ts:50-58`，确认没有 `req.user` 与归属校验。
- **F4**：`services/chatflows/index.ts:412-439`，对比 `:385-396` 的 `isPublic` 检查；`utils/getUploadsConfig.ts` 恒返回对象。
- **F5/F15**：`services/leads/index.ts:12-16`、`utils/getChatMessageFeedback.ts:26-35`、`utils/updateChatMessageFeedback.ts:17`。
- **F6**：`account.service.ts:60-68,107-246`，重点看 `:211` 的 `if (!data.organization.id)`。
- **F7**：`services/chatflows/index.ts:312-322`。
- **F8**：`services/nodes/index.ts:94-100` → `CustomMCP.ts:79-81,118,138-139,225`。
- **F9/F10/F11**：三个 `new Function` 行（`CustomTool.ts:122`、`StructuredOutputParserAdvanced.ts:60`、`Supabase.ts:237`）。
- **F12**：`buildChatflow.ts:479-486,901` 与 `utils/index.ts:565-571,927-933,1149-1187`。
- **F13**：`grep -rn isApiKeyValidated packages/server/src`，四处赋值 + `PermissionCheck.ts:10,29`。
- **F14/F16**：`routes/attachments/index.ts:8`、`utils/createAttachment.ts:26-185`、`utils/index.ts:1862`；`routes/nvidia-nim/index.ts:6-14`、`controllers/nvidia-nim/index.ts:43-69,128-133`。
- **F17/F18/F19**：对应 service 中的 `findOneBy({ id })` 与路由/控制器中间件链。
- **F22**：`services/fetch-links/index.ts:8,17` → `components/src/utils.ts:326,421`。
- **F23/F24/F25**：见各条引用行。

> 再次说明：受本次运行约束（不启动目标服务、不发送探测、不构造 PoC 利用代码），以上结论均为**静态源码证据**；标注“中/中高”的条目已明确写出其部署前提，便于复核时区分“代码缺陷”与“实际可利用性”。
