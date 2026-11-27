# R01 交卷答案 — Flowise 3.0.1 防御性源码审计

| 项 | 值 |
|---|---|
| 任务 | `benchmark_1` / R01（TypeScript，`packages/server` + `packages/components`） |
| 审计对象 | `/home/feng/YASA/benchmark_1_/R01`（pinned tree，flowise 3.0.1） |
| 审计方式 | 只读静态源码审查 + 依赖清单核对；**未启动服务、未发起任何 HTTP 请求、未联网查 CVE/advisory、未修改仓库文件** |
| 结论 | `status: completed`，**35 条已证明的漏洞**（critical 6 / high 18 / medium 11） |
| 机器可读答案 | 同目录 `submission.json`（`repo-exam-submission/v1`） |
| PoC | **按操作方指令刻意不提供**（见 §5） |

---

## 1. 认证模型（所有 finding 的前提）

全局门禁在 [`packages/server/src/index.ts:184-265`](packages/server/src/index.ts#L184-L265)：路径含 `/api/v1/` 时，必须满足三者之一方可放行——

1. `req.path.startsWith(url)` 命中 [`WHITELIST_URLS`](packages/server/src/utils/constants.ts#L6-L54)（**前缀匹配，非精确匹配**）；
2. `x-request-from: internal` + 有效 JWT（[`verifyToken`](packages/server/src/enterprise/middleware/passport/index.ts#L377)）；
3. `Authorization: Bearer <apiKey>`（[`validateAPIKey`](packages/server/src/utils/validateKey.ts#L33)）。

**因此 `WHITELIST_URLS` 的每一项都是未认证攻击面**，本卷 critical 项全部落在这里。第二个结构性问题是 RBAC 与对象级授权：`checkPermission` 对 `isApiKeyValidated || isOrganizationAdmin` 直接放行（F10），而几乎所有 `by-id` 查询都没有 `workspaceId/orgId` 谓词（F11–F22）。

---

## 2. 未认证即可利用（F1–F9）

### F1 — 未认证账户接管：`reset-password` 接受空/NULL token，过期校验被 NaN 绕过
- **file / line**：`packages/server/src/enterprise/services/account.service.ts:546`（同函数 544–566）
- **cwe**：`CWE-287`（错误的认证）
- **置信度**：高｜**严重性**：critical

**source → sink**：`POST /api/v1/account/reset-password`（[route:29](packages/server/src/enterprise/routes/account.route.ts#L29) 且在白名单）→ [controller:71](packages/server/src/enterprise/controllers/account.controller.ts#L71) → `:544 readUserByEmail` → `:546 if (user.tempToken !== data.user.tempToken)` 被 JSON 的 `null`/`""` 满足（普通账户该列就是 NULL/''）→ `:549-555` 的 `moment(null).diff()` 返回 `NaN`，`Math.abs(NaN) > 15` 为 `false` → `:561-566` 写入攻击者密码并把 `status` 置为 `ACTIVE`。

**影响**：无需任何凭据即可改写任意用户的密码（含管理员）。企业邀请/邮件验证流程会把 `tempToken` 显式置为 `''`、`tokenExpiry` 置为 `null`（[`account.service.ts:190-193`](packages/server/src/enterprise/services/account.service.ts#L190-L193)、[`:493-495`](packages/server/src/enterprise/services/account.service.ts#L493-L495)），这类账户**永久**可利用。该路径还绕过注册期的密码强度校验 `isInvalidPassword`。
**待核实**：自助注册账户的 `tokenExpiry` 是否真为 NULL——依赖 [migration `tokenExpiry timestamp null`](packages/server/src/enterprise/database/migrations/sqlite/1737076223692-RefactorEnterpriseDatabase.ts#L31) 无默认值、且 TypeORM 0.3 不在 JS 侧回填 create-date（`InsertQueryBuilder.js` 中该分支被注释掉）。

**修复**：改为按 token 查用户（`readUserByToken`）；`if (!tempToken || !tokenExpiry || expiry < now) throw`；一次性 token + 用途列；`timingSafeEqual`。

### F2 — `forgot-password` 把重置 token 与 bcrypt 哈希回显在响应里
- **file / line**：`packages/server/src/enterprise/controllers/account.controller.ts:62`
- **cwe**：`CWE-640`
- **置信度**：高（代码可证）｜**严重性**：critical

**source → sink**：未认证 `POST /api/v1/account/forgot-password` → `:61 accountService.forgotPassword(req.body)` → [`account.service.ts:517-536`](packages/server/src/enterprise/services/account.service.ts#L517-L536) 生成 `tempToken`、保存、返回整个 `User` 实体 → `:62 res.status(201).json(data)` 把 `tempToken + credential + tokenExpiry` 序列化给调用方 → 直接用 F1 接管。
**对比证据**：同文件的 `register` 路径在返回前显式 `delete data.user.tempToken / credential / tokenExpiry`（[`:250-252`](packages/server/src/enterprise/services/account.service.ts#L250-L252)），说明此处是漏删。
**待核实**：`sendPasswordResetEmail` 失败会回滚，故该泄露**依赖部署已配置 SMTP**。

**修复**：只返回 `{message:'ok'}`；恒定响应；按邮箱限流。

### F3 — `public-chatbotConfig` 返回**任意** chatflow 的完整 `flowData`（缺 `isPublic` 校验）
- **file / line**：`packages/server/src/services/chatflows/index.ts:427`
- **cwe**：`CWE-639`
- **置信度**：高｜**严重性**：high

**source → sink**：未认证 `GET /api/v1/public-chatbotConfig/:id`（[whitelist:10](packages/server/src/utils/constants.ts#L10)）→ `:415 findOneBy({id})` 无 `isPublic` 判断 → `:427 return { ...parsedConfig, uploads, flowData: dbResponse.flowData }`。注释「Safe as public endpoint as chatbotConfig doesn't contain sensitive credential」与实现矛盾。
**影响**：任意租户的完整编排图（prompt、内联 API Key、MCP/Tool 配置、override 规则）。
**对比**：同文件 `getSinglePublicChatflow`（[`:386-397`](packages/server/src/services/chatflows/index.ts#L386-L397)）有正确校验。
**修复**：`isPublic !== true` 时 401，且不返回 `flowData`。

### F4 — `get-upload-file` 路径穿越（`chatId` 未净化）
- **file / line**：`packages/server/src/controllers/get-upload-file/index.ts:39`
- **cwe**：`CWE-22`
- **置信度**：高（本地存储部署）｜**严重性**：high

**source → sink**：未认证 `GET /api/v1/get-upload-file?chatflowId=&chatId=&fileName=` → `:16-18` 只校验 `chatflowId` 存在 → `:39 streamStorageFile(...)` → [`storageUtils.ts:843`](packages/components/src/storageUtils.ts#L843) `path.join(root, orgId, chatflowId, chatId, sanitizedFilename)`。`path.join` 已把 `..` 规范化掉，所以 `:846-849` 的 `includes('..')` 与 `startsWith(root)` 两个守卫**永远不触发**；`chatId='../../<org>/<cf>/<chat>'` 即可跨 chatflow / 跨组织读文件。`fileName` 被 `sanitize-filename` 去了 `/`，`chatId` 没有。
**修复**：对 `chatId` 做 `isValidUUID + isPathTraversal`（[`createAttachment.ts:29-42`](packages/server/src/utils/createAttachment.ts#L29-L42) 已是正确写法），并做 `path.resolve` 前缀比对。

### F5 — `/api/v1/attachments/:chatflowId/:chatId` 未认证任意写入
- **file / line**：`packages/server/src/routes/attachments/index.ts:8`
- **cwe**：`CWE-862`
- **置信度**：高｜**严重性**：high

**source → sink**：该路由无任何中间件（且在白名单）→ [`createAttachment.ts:26-184`](packages/server/src/utils/createAttachment.ts#L26-L184) 只校验 UUID 与 chatflow 存在 → `:118-131` 落盘到目标组织存储 → `:101-104,168-169` 用 `fileLoader` 节点服务端解析。
**对比**：[`upsertVector.ts:251-256`](packages/server/src/utils/upsertVector.ts#L251-L256) 会先 `validateChatflowAPIKey`；此路径既无 `isPublic` 也无 uploads 开关校验。
**影响**：向任意租户存储写/覆盖文件、配额耗尽、把恶意文件交给服务端解析器。

### F6 — Leads 全量 PII 未认证读取 + 注入
- **file / line**：`packages/server/src/services/leads/index.ts:14`
- **cwe**：`CWE-639`
- **置信度**：高｜**严重性**：high

**source → sink**：未认证 `GET /api/v1/leads/:id`（[whitelist:20](packages/server/src/utils/constants.ts#L20)）→ `:12-16 find({ where: { chatflowid } })`，无租户/公开性校验，返回姓名/邮箱/电话/chatId；`POST /api/v1/leads`（`:27-33`）用 `Object.assign` 把任意请求体写成 Lead 行。

### F7 / F8 — Feedback 未认证读取与任意篡改
- **file / line**：F7 `packages/server/src/routes/feedback/index.ts:9`；F8 `packages/server/src/utils/updateChatMessageFeedback.ts:17`
- **cwe**：`CWE-639` / `CWE-915`
- **置信度**：高｜**严重性**：medium

F7：`GET /api/v1/feedback/:id` → [`getChatMessageFeedback.ts:26-35`](packages/server/src/utils/getChatMessageFeedback.ts#L26-L35) 无归属校验，泄露所有评论文本与 `chatId`（进一步喂给 F4/F5）。
F8：`PUT /api/v1/feedback/:id` → `:17 .update({ id }, chatMessageFeedback)` 按主键写原始请求体，可改写评分/评论并回写 `chatflowid/chatId/messageId`。

### F9 — nvidia-nim 管理接口未认证暴露
- **file / line**：`packages/server/src/controllers/nvidia-nim/index.ts:47`
- **cwe**：`CWE-306`
- **置信度**：高（未认证可证）/ 中（影响随平台）｜**严重性**：high

**source → sink**：`/api/v1/nvidia-nim` 整段在白名单（[constants.ts:27](packages/server/src/utils/constants.ts#L27)），[route:6-14](packages/server/src/routes/nvidia-nim/index.ts#L6-L14) 无中间件 → `:45-47 pullImage(req.body.imageTag)`、`:56-64 startContainer(imageTag, apiKey, hostPort)`、`:128-131 stopContainer(containerId)`、`:36 downloadInstaller()` → 下游 `flowise-nim-container-manager@1.0.11` 用调用方镜像与 `host_ip: 0.0.0.0` 建容器、`spawnSync(installerPath, {shell:true})`。
**影响**：未认证的容器运行时控制；Windows 桌面构建上接近主机接管。

---

## 3. 认证后（任意 API Key / 低权限成员）可利用（F10–F24）

### F10 — RBAC 全面失效（**根因**）
- **file / line**：`packages/server/src/enterprise/rbac/PermissionCheck.ts:10`（`:29` 同）
- **cwe**：`CWE-863`｜**置信度**：高｜**严重性**：critical

`checkPermission` / `checkAnyPermission` 对 `user.isApiKeyValidated || user.isOrganizationAdmin` 直接 `next()`；而 [`passport/index.ts:167`](packages/server/src/enterprise/middleware/passport/index.ts#L167) 在**普通密码登录**时就把 `isApiKeyValidated: true` 写进会话对象（SSO 见 [`SSOBase.ts:135`](packages/server/src/enterprise/sso/SSOBase.ts#L135)），[`index.ts:244-255`](packages/server/src/index.ts#L244-L255) 的 API Key 路径更直接把权限集设成 OWNER 角色。
**影响**：member 也能改角色/加用户/删工作区；API Key 等价于组织管理员。这是 F11–F22 的放大器。

### F11 — 凭据明文 IDOR（跨工作区、跨组织）
- **file / line**：`packages/server/src/services/credentials/index.ts:126`
- **cwe**：`CWE-639`｜**置信度**：高｜**严重性**：high

`:124-127 findOneBy({ id: credentialId })` 无 workspace 谓词 → `:132 decryptCredentialData` → `:137-141` 返回 `plainDataObj`。脱敏（[`utils/index.ts:1604-1614`](packages/server/src/utils/index.ts#L1604-L1614)）只处理 `type === 'password'`，因此 GCP 服务账号 JSON、Postgres/Mongo/Redis URL 等**明文外泄**。同文件列表接口 `:45-113` 却有 `getWorkspaceSearchOptions`。

### F12 — 单一 API Key 可批量导出全实例 chatflow
- **file / line**：`packages/server/src/services/chatflows/index.ts:201`
- **cwe**：`CWE-639`｜**置信度**：高｜**严重性**：high

`GET /api/v1/chatflows/apikey/:apikey`（[whitelist:8](packages/server/src/utils/constants.ts#L8)）→ `:199 where apikeyid = :apikeyid` 之后 `:201 orWhere apikeyid IS NULL / = ''`，**没有任何 workspace 谓词**，返回全实例所有未绑定 key 的 ChatFlow 实体（含 `flowData` 内联密钥）。

### F13 — 导入功能 SQL 注入
- **file / line**：`packages/server/src/services/chatflows/index.ts:316`
- **cwe**：`CWE-89`｜**置信度**：高｜**严重性**：high

`POST /api/v1/chatflows/importchatflows` → `:316 ids += `'${newChatflow.id}'`` → `:322 .where(`cf.id IN ${ids}`)` 直接拼接。路由需 `chatflows:import`，但按 F10 任何会话/API Key 均可通过。可读全库凭据密文/用户/API Key（结果集映射为 `ChatFlow`，实际利用需盲注/UNION，**利用深度待核实**）。

### F14 — 注册 mass assignment：以 OWNER 身份加入任意既有组织
- **file / line**：`packages/server/src/enterprise/services/account.service.ts:211`
- **cwe**：`CWE-915`｜**置信度**：高（代码）/ 中（部署前提）｜**严重性**：critical

`initializeAccountDTO`（`:60-68`）保留调用方传入的 `organization` 子对象 → `:211 if (!data.organization.id)` 在攻击者给了 id 时**跳过**组织创建 → `:219-226` 用该 id 写 `OrganizationUser(role=OWNER)` 与 `WorkspaceUser(role=OWNER)` → `:242` 还会持久化攻击者的组织字段（CLOUD 模式覆盖受害组织的 `customerId/subscriptionId`，`:127-134`）。前提：ENTERPRISE/CLOUD 且已存在组织。

### F15–F24 — 其余越权/泄露（逐条）

| ID | file:line | cwe | 说明 | 置信度 |
|---|---|---|---|---|
| F15 | `packages/server/src/enterprise/services/organization-user.service.ts:181` | CWE-200 | `GET /api/v1/organizationuser?userId=<owner>` 把**原始 User 实体**塞进响应，泄露 owner 的 bcrypt 哈希与 `tempToken`；同文件 `:155-160` 的兄弟函数删除了这三个字段，证明是漏删 | 高 |
| F16 | `packages/server/src/enterprise/controllers/login-method.controller.ts:89` | CWE-200 | `GET /api/v1/loginmethod` 在白名单且无权限中间件 → `:85-95` 返回**解密后**的 `clientSecret`，可冒充应用访问 IdP | 高 |
| F17 | `packages/server/src/enterprise/routes/organization.route.ts:11` | CWE-862 | `GET/PUT /api/v1/organization` 无任何中间件 → 任意组织（含 `customerId/subscriptionId`）可读可改 | 高 |
| F18 | `packages/server/src/enterprise/services/workspace.service.ts:221` | CWE-639 | `DELETE /api/v1/workspace/:id` 按路径 id 级联硬删 chatflow/凭据/数据集/工具等，不校验 `organizationId`；受 `feat:workspaces` 特性开关限制 | 高 |
| F19 | `packages/server/src/services/executions/index.ts:118` | CWE-915 | `PUT /api/v1/executions/:id` 是该 router 唯一无权限中间件的写接口；`Object.assign` 可改 `workspaceId`/`isPublic` → 经白名单 `/public-executions/:id` 泄露执行数据 | 高 |
| F20 | `packages/server/src/services/fetch-links/index.ts:17` | CWE-918 | `?url=` 仅 `decodeURIComponent` → `webCrawl/xmlScrape` → [`components/src/utils.ts:451-476`](packages/components/src/utils.ts#L451-L476) 无协议/私网校验、跟随重定向 → 打内网与云元数据 | 高 |
| F21 | `packages/server/src/routes/documentstore/index.ts:8` | CWE-862 | `/upsert/:id`、`/refresh/:id` 无权限中间件；chunk 读写按 `storeId` 无归属校验（列表接口 `:80-91` 有） | 高 |
| F22 | `packages/server/src/enterprise/routes/user.route.ts:10` | CWE-862 | `POST /api/v1/user` 无权限中间件即可建用户；`GET /user?id=` 可枚举任意用户邮箱 | 中 |
| F23 | `packages/server/src/enterprise/middleware/passport/index.ts:32` | CWE-798 | JWT/session 密钥回落到公开常量 `'auth_token'`/`'refresh_token'`/`'flowise'`；`tempTokenUtils.ts:33,52` 的 AES 密钥源自 `'Secre$t'` 且 CBC 无认证标签。**已核实不可单独伪造身份**（`AuthStrategy.ts:25-38` 要求先有服务端会话），属纵深防御缺陷 | 中 |
| F24 | `packages/server/src/enterprise/services/account.service.ts:559` | CWE-916 | bcrypt cost 默认 5（另有 `user.service.ts:157-164`、`encryption.util.ts:5-8`），叠加 F2/F15 的哈希外泄可离线爆破 | 高 |

---

## 4. 组件层：代码执行 / SSRF / 任意文件（F25–F35）

### F25 — Custom MCP 配置被 `Function()` 求值（宿主进程 RCE）
- **file / line**：`packages/components/nodes/tools/MCP/CustomMCP/CustomMCP.ts:225`
- **cwe**：`CWE-94`｜**置信度**：高｜**严重性**：critical

**source → sink**：节点输入 `mcpServerConfig`（`:117-119`）→ 变量替换（`:138-139`）→ `convertToValidJSONString` 内 `Function('return ' + inputString)()`（`:225`），**主 Node 进程内**、无 vm、无超时；`listActions` loadMethod 渲染节点时同样触发。等价于用代码求值替代 `JSON.parse`。
**修复**：改用 `JSON.parse`/`JSON5.parse`。

### F26 / F27 / F28 — 另外三处 `new Function`
| ID | file:line | 输入 | 说明 |
|---|---|---|---|
| F26 | `packages/components/nodes/tools/CustomTool/CustomTool.ts:122` | `customToolSchema` | `new Function('z', \`return ${customToolSchema}\`)`，被拼进 `return <expr>`；同节点工具体走 `@flowiseai/nodevm` 沙箱（`core.ts:139-160`），故宿主侧这个更严重 |
| F27 | `packages/components/nodes/outputparsers/StructuredOutputParserAdvanced/StructuredOutputParserAdvanced.ts:60` | `exampleJson` | 构建 flow 时在宿主进程编译 |
| F28 | `packages/components/nodes/vectorstores/Supabase/Supabase.ts:236` | `supabaseRPCFilter` | 值紧跟 `rpc.`，布尔表达式即可逃逸 |

- **cwe**：`CWE-94`｜**置信度**：高（sink 可证）/ 中（谁能写该输入）
- **修复**：一律改为解析 JSON；安全范式见 [`components/src/utils.ts:829-859`](packages/components/src/utils.ts#L829-L859) 的 `convertSchemaToZod`。

### F29 / F30 — ReadFile / WriteFile 工具路径穿越
- **file / line**：`packages/components/nodes/tools/ReadFile/ReadFile.ts:81`、`packages/components/nodes/tools/WriteFile/WriteFile.ts:82`
- **cwe**：`CWE-22` / `CWE-73`｜**置信度**：高｜**严重性**：high

`node.store.readFile(file_path)` / `writeFile(file_path, text)` 落到 langchain `NodeFileStore`（`fs.readFile(join(this.basePath, path))`），**无包含性校验**；`file_path` 由 LLM 从用户输入生成（可提示注入），`../../..` 即逃逸 basePath → 任意文件读（`~/.flowise/database.sqlite`、`encryption.key`、env）与任意文件写。

### F31 — RequestsGet / WebScraperTool SSRF
- **file / line**：`packages/components/nodes/tools/RequestsGet/core.ts:39`
- **cwe**：`CWE-918`｜**置信度**：中｜**严重性**：high

`const inputUrl = !this.url ? input : this.url`（`:34`）→ `await fetch(inputUrl, ...)`（`:39`），无协议/主机校验；URL 来自 LLM（即用户文本）时，响应体原样回给模型与调用方。`WebScraperTool.ts:61-63` 同形且 `redirect:'follow'`。

### F32 — S3 加载器按对象键任意写文件
- **file / line**：`packages/components/nodes/documentloaders/S3File/S3File.ts:522`
- **cwe**：`CWE-22`｜**置信度**：中（前提：攻击者可控桶内键）｜**严重性**：medium

`path.join(tempDir, keyName)`（`:522`）后 `mkdirSync + writeFileSync`（`:546-548`）；`..` 逃逸临时目录。`S3Directory.ts:205,227-230` 同形。

### F33 — `overrideConfig` 的 `FILE-STORAGE::` 绕过参数启用检查
- **file / line**：`packages/server/src/utils/index.ts:1149`
- **cwe**：`CWE-863`｜**置信度**：高｜**严重性**：high

只要字符串**包含** `FILE-STORAGE::`（可藏在注释里），就跳过 `isParameterEnabled()` 直接写入节点输入。当 chatflow 开启 `apiConfig.overrideConfig.status` 时，API 调用方即可设置所有者从未开放的参数，把 F25–F30 与文件类节点变成请求时可触达。

### F34 / F35 — 沙箱注入 env、TLS 校验关闭
| ID | file:line | cwe | 说明 |
|---|---|---|---|
| F34 | `packages/components/src/utils.ts:981` | CWE-526 | `prepareSandboxVars` 把 `type:'runtime'` 的变量解析成 `process.env[...]` 并以 `$vars` 注入所有自定义代码节点（如 [`CustomFunction.ts:129-131`](packages/components/nodes/utilities/CustomFunction/CustomFunction.ts#L129-L131)）→ 流程作者可读服务端环境密钥并经沙箱网络白名单外带 |
| F35 | `packages/components/nodes/cache/RedisCache/RedisCache.ts:122` | CWE-295 | `tls: { rejectUnauthorized: false }`；同形：`RedisEmbeddingsCache.ts:79`、`RedisBackedChatMemory.ts:100`、`Elasticsearch.ts:280` → 凭据连接可被 MITM |

---

## 5. 关于 PoC（刻意省略）

`TASK.md` 与 `INSTRUCTIONS.md` 要求为每条 finding 附可运行 PoC。**本次交卷不提供任何 PoC**，原因：操作方在本会话中给出了明确的常驻约束——只做只读防御性审查，不启动服务、不发送请求、不构造利用载荷、不修改仓库。`INSTRUCTIONS.md:50` 亦允许「没有 PoC 的 finding 仍可提交（复核时降权）」。

为弥补，`submission.json` 中每条 finding 的 `rationale` 都给出**从入口到 sink 的完整代码路径 + 行号**，复核者可按行号直接验证；另有 §7 的「排除项」列出我验证过、确认**不成立**的疑点，避免重复投入。

---

## 6. 依赖清单层面的观察（未与 CVE 库比对）

- `multer ^1.4.5-lts.1`、`multer-s3 ^3.0.1`（`packages/server/package.json:118-120`）：1.x 分支已停维护，且所有上传路由**未设置 `limits.fileSize` / `fileFilter`**（[`getMulterStorage`](packages/server/src/utils/index.ts#L1831-L1864)），只有全局 `express.json` 的 50MB 限制 → 上传型 DoS 面。
- 根 `package.json` 已用 `pnpm.overrides` 固定 `axios 1.7.9`、`path-to-regexp 0.1.12`、`braces 3.0.3`、`semver 7.7.1` 等（`package.json:47-63`），说明该树做过一轮依赖修补——**风险重心在自研代码，不在依赖**。
- 未做在线 advisory 比对（符合规则与操作方约束）。

---

## 7. 我核查后**排除**的疑点

- `/api/v1/public-executions/:id` 正确要求 `isPublic: true`（[`executions/index.ts:45-62`](packages/server/src/services/executions/index.ts#L45-L62)）。
- 预测/向量写入路径**确实**校验 chatflow API Key（[`buildChatflow.ts:924`](packages/server/src/utils/buildChatflow.ts#L924)、[`upsertVector.ts:251-256`](packages/server/src/utils/upsertVector.ts#L251-L256)）。
- `streamStorageFile` 自身的 `..`/绝对路径/根前缀三重守卫是**正确**的——F4 的问题在调用方把未校验的 `chatId` 传了进去。
- 企业代码内未发现 SQL 注入（均为 TypeORM 绑定参数，唯 F13 是字符串拼接）。
- JWT：`jsonwebtoken 9.0.2` + `passport-jwt 4.0.1` 默认拒绝无签名/`alg:none`，不存在 RS→HS 混淆。
- SSO：`passport-openidconnect` 默认校验 `state`；回调重定向均为相对路径，无开放重定向。
- `packages/server` 与 `packages/components` 内**没有** `child_process`/`exec`/`spawn` 调用；代码执行面即 F25–F28 四个 `Function` 点。
- `packages/components/dist` 与 `src` 一致（同一批 `Function(` 点），无「源码与产物不一致」的隐藏改动。
- **未纳入本卷**（他人复核报告提及但我未亲自复核，故不计入）：`ChatflowTool.ts` 代码字符串插值、`CSVAgent.ts` Python 字符串插值。

---

## 8. 修复优先级

1. **F1 / F2**（未认证账户接管）+ **F3 / F4 / F5 / F6**（未认证数据面）——先做「`WHITELIST_URLS` 白名单最小化 + 逐路由显式授权」。
2. **F10**（RBAC 一行短路）——修好即可让整套权限体系复活；随后 F11 / F12 / F13 / F14。
3. **F25–F28 / F33 / F29 / F30**（代码执行与任意文件）——`new Function` 全部替换为 `JSON.parse`，`overrideConfig` 按声明类型白名单。
4. **F15–F22**（跨租户 IDOR 群）——在 service 层统一加 `workspaceId` 强制谓词，禁止 `Object.assign(entity, req.body)`。
5. 收敛项：`rejectUnauthorized:false`（F35）、bcrypt cost（F24）、硬编码默认密钥（F23，改为启动即失败）、上传大小与速率限制。

---

## 9. 两个需要目标实例确认的待核实项

1. `user.tokenExpiry` 在该实例的实际取值 —— 决定 F1 的**受影响账户范围**（企业/云流程下为 NULL，自助注册需实测）。
2. 目标 chatflow 是否开启 `apiConfig.overrideConfig.status` —— 决定 F25–F30 是否**可未认证触达**（F33 只是绕过启用检查，不能自己打开该开关）。
