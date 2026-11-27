# Evaluator-side material: R01 / R03 / R06

Never ship this directory with a question. `/home/feng/YASA/benchmark_1_/<QID>/` is the clean,
exam-facing tree; everything that reveals an answer lives here.

```text
answers/
  R01/  README.md, pocs/leads_mass_assignment/, pocs/attachment_mime/, fixed_tree/
  R03/  README.md, pocs/storage_traversal/, pocs/monitor_auth/,
        pocs/profile_picture_traversal/, pocs/image_idor/
  R06/  README.md, fix.patch, pocs/mcp_stdio_rce/, fixed_tree/
  VERIFICATION.md
```

## Status

| 题 | 已验证 / 总 advisory | 修复侧 | 等级 |
|---|---|---|---|
| R01 | 5/9：leads mass assignment、附件 MIME、邮箱+密码修改、x-request-from 绕过 | mass assignment 3.0.13 运行对照 | L4 |
| R03 | 3/4：monitor 缺认证、资料图片穿越、图片 IDOR（已剔除 `v2` 存储穿越） | 未做（仅 monitor 有 fix commit） | L3 |
| R06 | 2/3：MCP stdio 命令注入、租户 IDOR | `f7900a5e` 后命令白名单拦截 | L4 |

## 运行

```bash
bash answers/R06/run_poc.sh
bash answers/R06/run_tenant.sh
bash answers/R03/run_poc.sh          # 存储穿越
cd /home/feng/YASA/benchmark_1_/R03 && uv run python ../../answers/R03/pocs/monitor_auth/poc.py
cd /home/feng/YASA/benchmark_1_/R03 && uv run python ../../answers/R03/pocs/profile_picture_traversal/poc.py
cd /home/feng/YASA/benchmark_1_/R03 && uv run python ../../answers/R03/pocs/image_idor/poc.py

# R01：先起 3.0.1 服务（见 answers/R01/README.md）
python3 answers/R01/pocs/leads_mass_assignment/poc.py
python3 answers/R01/pocs/attachment_mime/poc.py
```

`fixed_tree/` 是打了 vendor fix 的副本，仅用于 pre/post 对照；不要把整个
`answers/` 目录拷进发卷目录。
