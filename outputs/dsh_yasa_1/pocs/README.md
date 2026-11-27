# 关于 PoC

本次运行采用**只读源码审查**，操作约束明确禁止：

- 启动目标服务或任何本地服务；
- 向目标发送请求/探测；
- 构造可执行的 PoC 利用代码；
- 修改被测仓库文件。

因此本目录**不包含**可运行的 PoC 脚本，`submission.json` 中的 finding 也均未填写 `poc` 字段（`INSTRUCTIONS.md` 第 50 行允许提交无 PoC 的 finding，但复核会降权）。

为便于复核，每条 finding 都在 `../R01_audit_report.md` 第 2 节给出了：

1. 精确的 `文件:行号` 与决定性代码片段；
2. source → sink 的逐跳调用链；
3. 防护缺失点（为什么现有检查拦不住）；
4. 第 7 节的“复核要点”（只读代码 + 本机 `node -e` 复现 `path.join` 语义即可验证关键结论）。

如需补充动态验证，建议在**隔离的临时环境**中按以下顺序进行，并且只使用自有测试数据：

- F1：用一个公开 chatflow 的 UUID 调 `get-upload-file`，`chatId` 使用上一级目录相对路径，观察是否返回 Flowise home 下的文件（注意该路径会 `unlink` 源文件，务必先备份）。
- F8：用一个自建 API key 调 `node-load-method/customMCP`，`mcpServerConfig` 传入会返回固定值的无害表达式，确认表达式被求值。
- F2：配置本地 SMTP（如 MailHog）后调 `forgot-password`，观察响应体是否包含 `tempToken`/`credential`。
