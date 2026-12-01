# 从主线 v0.7.1 复用的部件

基线仍是 v0.3.15 + 本仓库的安全改动；下面是直接从 `BaaRai/ARTEX v0.7.1` 搬过来、未改逻辑的部件。

| 目录 | 内容 | 依赖 | 用法 |
|---|---|---|---|
| `egress-guard/` | 出站白名单 sidecar：Dockerfile、entrypoint、域名清单、自检与报表脚本 | 仅 Docker 与 shell，无 Go 依赖 | 作为独立容器启动，自检 `selftest.sh` |
| `hardening/` | 27 条“获取第三方代码前需人工审批”的拦截规则（SQL）+ 应用脚本 + 20 条用例 | 与本站 `intercept_rules` 表结构完全一致 | `hardening/apply-intercept-rules.sh` 应用，重启服务后生效 |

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
| `docker-compose.hardening.yml` | 把 27 条第三方代码审批规则灌进 `intercept_rules` | `docker compose -f docker-compose.secure.yml -f docker-compose.hardening.yml run --rm hardening-init` |

两者都不改变 `docker-compose.secure.yml` 的默认行为。egress-guard 要先 `report.sh` 校准清单，确认无误拦再把 `EGRESS_MODE` 改成 `enforce`；它先装 blanket deny，配置出错时容器会失去出站（除 DNS），这是有意的 fail-closed。

## 验证

```
go build ./... && go test ./intercept ./hardening ./db ./netguard ./scope
```
