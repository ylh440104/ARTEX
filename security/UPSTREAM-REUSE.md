# 从主线 v0.7.1 复用的部件

基线仍是 v0.3.15 + 本仓库的安全改动；下面是直接从 `BaaRai/ARTEX v0.7.1` 搬过来、未改逻辑的部件。

| 目录 | 内容 | 依赖 | 用法 |
|---|---|---|---|
| `egress-guard/` | 出站白名单 sidecar：Dockerfile、entrypoint、域名清单、自检与报表脚本 | 仅 Docker 与 shell，无 Go 依赖 | 作为独立容器启动，自检 `selftest.sh` |
| `hardening/` | 5 条“获取第三方代码前需人工审批”的拦截规则（SQL）+ 应用脚本 + 20 条用例 | 与本站 `intercept_rules` 表结构完全一致 | `hardening/apply-intercept-rules.sh` 应用，重启服务后生效 |


## 为跑 hardening 用例新增的唯一改动

`intercept/intercept.go` 增加 `SetRulesForTest`（测试接缝，约 12 行）。生产路径不走它，规则仍从数据库加载。


## 与本站既有实现的对照

- `mcphttp/ssrf.go`（上游）没有搬：`netguard` 已在拨号层拦 loopback / link-local / 云元数据，且能抗 DNS 重绑定。
- `sandbox/`（上游 docker-per-task 沙箱）没有搬：它耦合 db、config 与 worker 装配，属于需要适配的移植，不是照搬。
- `intercept/argv*.go` 系列没有搬：依赖上游 intercept 的内部结构，本站版本不同；规则层面的能力已由 `hardening/intercept-rules.sql` 覆盖。


## 接成可选覆盖层

| 覆盖文件 | 作用 | 启用方式 |
|---|---|---|
| `docker-compose.egress-guard.yml` | 宿主机 DNS+iptables 出站白名单（sidecar），默认 `monitor` 只记录 | `docker compose -f docker-compose.secure.yml -f docker-compose.egress-guard.yml up -d` |
| `docker-compose.hardening.yml` | 把 5 条第三方代码审批规则灌进 `intercept_rules` | `docker compose -f docker-compose.secure.yml -f docker-compose.hardening.yml run --rm hardening-init` |

两者都不改变 `docker-compose.secure.yml` 的默认行为。egress-guard 要先 `report.sh` 校准清单，确认无误拦再把 `EGRESS_MODE` 改成 `enforce`；它先装 blanket deny，配置出错时容器会失去出站（除 DNS），这是有意的 fail-closed。


## 默认开启与技能继承

审批规则不再需要手动灌入：`db/hardening_seed.go` 把 `db/hardening_rules.sql`（与 `hardening/` 下同名文件字节一致，有测试盯住）嵌入二进制，首次启动执行一次并写入设置键 `hardening_rules_v1`。之后运维删改的规则不会被覆盖。

- 关闭：`ARTEX_HARDENING_RULES=off`
- 重新灌入：删掉 `settings` 表里对应的键后重启

从 v0.7.1 一并继承的纯知识型技能（不依赖额外服务）：`api-security`、`codeaudit`、`patch-diff`、`php2shell`、`edr-bypass-re`、`third-party-code-review`。

未继承的三个技能依赖我们未部署的服务或二进制：`bbot-recon`（需要 bbot）、`ghidra`（需要 Ghidra sidecar）、`rea`（需要 rea MCP）。


## llmpool 升级（非新增包）

`llmpool` 本来就在本仓库并且已经接入 `server/llmpool.go`；这轮是把 `pool.go`、`health.go` 换成上游版本，并补上它的三个测试：

- `Registry.RecordCall(ctx, id, stream, committed, err)`：把“流已经吐出部分内容才断”和“硬失败（401/429/超时）”分开，前者不摘除节点，避免跑分中途因为一次半截流就把可用模型踢掉。
- 冷却策略按 tripped 次数增长，而不是固定惩罚。
- 成员结构 `Member` 字段与我们的调用方完全一致，属于无接口变更的替换。


## 验证

```
go build ./... && go test ./intercept ./hardening ./db ./netguard ./scope
```
