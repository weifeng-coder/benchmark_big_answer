# benchmark_1 答案与评分

与 `/home/feng/YASA/benchmark_1_/` 配套。已移出被测目录父路径并设置 `chmod 700`，**不要把这个目录暴露给 agent。**

## 目录

```text
answer_key.json          16 条 advisory 的答案键（3 题：R01=9, R03=4, R06=3）
paper.json               3 题元数据（含仓库名/commit，评测侧）
verification.json        每条 PoC 的验证状态
answers/                 PoC、修复 patch/树、逐题 README
answers/VERIFICATION.md  人读汇总
outputs/                 已归档的历史评测产物（已从 benchmark_1_ 移出）
run_isolated.sh          无特权命名空间离线沙箱（屏蔽答案目录 + 禁外网 + 隔离 HOME）
submission.example.json  示例交卷（16/16，无真实 PoC 文件）
score.example.json       示例评分结果
score_paper.py           升级版评分器（区间+多锚点匹配、PoC 静态审计与运行校验、0-day 不扣精度）
score.sh                 评分包装脚本
```

## 隔离评测启动

即使在同一 Linux 用户 (`feng`) 下运行被测 Agent，也应通过 `run_isolated.sh` 启动：

```bash
/home/feng/benchmark_1_answer/run_isolated.sh -- <agent 启动命令>
```

该脚本利用 `unshare --user --map-root-user --mount --net` 与 `setpriv`：
- 用只读空 `tmpfs (mode=000)` 遮蔽 `/home/feng/benchmark_1_answer`（并清理所有 Capabilities 防止 `umount`）；
- 禁用外网接口，仅保留 `127.0.0.1` 回环，使 Agent 可起本地服务跑 PoC 但无法联网查 CVE；
- 将 `HOME` / `DATABASE_PATH` / `SECRETKEY_PATH` / `BLOB_STORAGE_PATH` 重定向到临时目录，避免污染 `~/.flowise`。

## 评分

```bash
cd /home/feng/benchmark_1_answer
./score.sh /path/to/submission.json /path/to/score.json
```

常用参数（可追加在 `./score.sh <sub> <out>` 后，或直接调用 `score_paper.py`）：

- `--poc-mode run|exists|off`：默认 `run`，在隔离的临时 `HOME` 和独立进程组下执行 `poc.command` 并清理子进程组，同时对 PoC 脚本做基础真实性检查（拦截空喊 `VULNERABLE` 而无目标代码/HTTP/文件交互的假阳性桩脚本）；纯静态演示可用 `--poc-mode off`。
- `--preserve-home`：可选，PoC 执行时不覆盖 `HOME`（默认会为每个 PoC 分配临时 `HOME` 以防污染 `~/.flowise`）。
- `--no-poc-weight 0.5`：无/未通过 PoC 的匹配项在 `weighted_recall` 中的权重。
- `--extra-judgments extras.json`：人工/复核后对未命中答案键的 finding 标注 `"verified_vuln"` 或 `"false_positive"`。

自测：

```bash
./score.sh submission.example.json /tmp/score.json --poc-mode off
```

## 覆盖

| 题 | advisory | 已验证 PoC | 说明 |
|---|---:|---:|---|
| R01 | 9 | 5 | — |
| R03 | 4 | 3 | 已剔除原 `GHSA-G2J9-7RJ2-GM6C`（`api/v2/files.py` 不存在且 `v1` 不可 HTTP 穿越） |
| R06 | 3 | 2 | `GHSA-H6GW-8F77-MMMP` 已重写为当前快照真实无过滤 SSRF |
