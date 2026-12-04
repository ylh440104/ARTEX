# 与同类项目的机制对照

参考对象：sapper-v2（Nüwa 树，634 队冠军，8 小时无人值守，1B token 打赢 4.5B）、
PentAGI、Xalgorix、Decepticon、dsh-redteam-mode。

这张表只记“我们对应哪个开关”，不抄实现。

## sapper-v2 的六个机制

| 它的机制 | 它怎么做 | 我们的对应 | 状态 |
|---|---|---|---|
| **Economy（模型分层）** | 指挥/将军用 GLM-5.3，士兵/侦察用便宜 flash，“大脑精英决策，轻脑量产” | **按角色绑定 profile**：`agentKey` 分 `goals/planner/worker/mainagent`，各自可绑不同 `llm_profiles`（`effectiveProfileForAgent`） | 已有能力，缺文档 |
| **History（分层事实图）** | 标题 / 摘要 / 证据三层，先读标题，按需下钻 | `list_findings` 只返回 id+摘要+状态，详情走 `node_detail`；`findings` 表有 name/summary/evidence | 已有 |
| **Create（开新 AI）** | tmux 里敲 `claude` 回车 | 不需要：我们是进程内 planner/worker，不是多终端编排 | 不适用 |
| **Language（AI 互相打字）** | 往彼此输入框里打字 | 不需要：任务间通过事实库与 `add_task_hint` 交接 | 不适用 |
| **Watchdog（零策略看护）** | 纯脚本：崩溃用 `--continue` 重启、额度死了换 key、到点收尾 | `start.sh` 重启循环 + `llmpool` 健康/冷却 + `engine_timeout` 到点收尾 + `Guard` 停滞门禁 | 部分覆盖 |
| **Scout（先判断难度）** | 4 分钟侦察，决定派士兵还是将军 | **`target-triage` 技能 + prompt 规则**（本轮新增） | 新增 |
| **Handover（上下文交接）** | 上下文饱和时写交接文档，自己当自己的继任者 | `compaction`（窗口阈值压缩）+ `transcript`（可回放）+ `noa` 实验压缩 | 部分覆盖 |

## Xalgorix 的机制

| 它的机制 | 我们的对应 | 状态 |
|---|---|---|
| **independent verifier**（独立复现每条 finding，做不出来标“待复核”） | `record_finding_verification` + `finding_verifications` 表（三态：reproduced/inconclusive/failed） | 已实现 |
| 22 阶段方法论 | 单资产五维 + 内网六维覆盖度 | 等价 |
| `--privileged` 容器 + root 沙箱 | 反向取舍：我们做执行器分离 + Landlock，不给特权 | 有意不同 |

## Decepticon 的机制

| 它的机制 | 我们的对应 | 状态 |
|---|---|---|
| 管理面（LiteLLM/Neo4j/LangGraph） | Postgres 单一事实库 + `llm_profiles` | 有意简化 |
| 专家服务按需启动（`ops_start("ad")`） | 技能按需加载（`skills/*/SKILL.md`） | 等价但更轻 |
| RoE 与 Plan 分离 | 任务 `goal` + `task_scope` + 审批闸 | 等价 |

## dsh-redteam-mode 的机制

| 它的机制 | 我们的对应 | 状态 |
|---|---|---|
| 隧道必须认证（frp token / chisel 账号） | `guard/tunnel.go` 门禁 | 已实现 |
| 单资产五维、未完成不收口 | `asset_coverage_dims` + `mark_asset_coverage` | 已实现 |
| 内网六维队列 | `host_coverage` + `register_host_access` | 已实现 |

## Black-cat（Claude Code RedTeam Skill，无 LICENSE）

| 它的机制 | 我们的对应 | 状态 |
|---|---|---|
| 状态机带回边：RECON ⇄ ENUMERATE ⇄ VALIDATE | 提示词新增“证伪要产生新假设”+“允许回头” | 本轮新增（只借思想，未复制文本） |
| 证伪产生新假设（sqlmap negative → 可能是 ORM → 转批量赋值） | 同上，含 4 类常见误判与下一步 | 本轮新增 |
| 结论三要素：observation / reproduction / impact | reproduction 已有 `record_finding_verification`；观察来自证据门禁；**impact 由提示词强制成文** | 部分新增 |
| case_ledger.jsonl 作为唯一机器真相源 | 我们的 `activity` + `findings` + `finding_verifications` 是同一角色 | 等价 |
| 黑板自动折叠、verify --report 机器关口 | 报告已有覆盖度/欺骗/证据小节；缺“REPORT 前机器校验” | 未做 |

**为什么没照搬**：该仓库无 LICENSE 文件，默认保留所有权利；只能借鉴思路并自行表述，不能复制其文本。


## 怎么用这张表

### 想让便宜模型跑量（sapper 的 Economy）

在「系统 → 模型」里给 `worker` 角色绑定一个便宜 profile，
`planner` / `mainagent` 仍用强模型。效果：并发广度扫描由便宜模型承担，
决策与报告仍由强模型把关——这就是“1B 打赢 4.5B”的结构，不需要改代码。

### 想省 token（History 分层）

不要在 worker 提示词里要求“把已有漏洞全文贴出来”；用 `list_findings` 拿摘要，
需要细节时再用 `node_detail` / `get_finding_traffic` 下钻。

### 想长时间无人值守（Watchdog）

三层已经拆开：
- 进程崩溃 → `start.sh` 重启；
- 模型额度死 → `llmpool` 冷却与换节点；
- 任务卡死/被牵着走 → `guard` 的停滞与迷宫门禁 + `engine_timeout` 收尾。

缺的是“崩溃后用 `--continue` 接着跑”的会话级恢复：我们的任务状态在 Postgres 里，
重启后由引擎按意图队列续跑，语义等价，但**没有** sapper 那种“把上下文摘要写成交接文档”的动作。
