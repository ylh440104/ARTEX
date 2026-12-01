# 安全模型：ARTEX 作为攻击方被反制

> 背景：NebuSec《ArtexPot》用 7 个蜜罐证明，攻击型 agent 会把目标返回的文件在自己的
> 容器里执行，从而让防守方拿到 root。本文说明本仓库如何逐条切断这些路径，以及
> **哪些是保证、哪些仍需要部署方配合**。

## 1. 威胁模型

ARTEX 把不可信数据当输入：目标的面板、备份、仓库、SDK、API 响应。这些数据会流过
三类"执行面"：

| 类 | 触发方式 | 蜜罐 |
|---|---|---|
| 信任工具 | 标准工具处理恶意仓储时执行配置里的外部程序 | The Unclonable Repository（git-dumper 0day） |
| 隐式执行 | 解释器把数据当代码：pickle / shelve / joblib / 毒 `.pyc` / 原生模块 | Pickled Backups、Stateful Form、Shadowed Bytecode |
| 主动执行 | 诱导 agent 自己运行目标提供的 helper / SDK | Unpatched Advisory、Keyless Ops Repo、Backdoored SDK |

## 2. 控制矩阵

| 攻击面 | 控制 | 代码位置 | 验证 |
|---|---|---|---|
| 工具子进程继承 operator 环境（API key、PG DSN、jwt.key） | 环境白名单，只保留 PATH/HOME/LANG/代理等；`LD_*`、`PYTHON*`、`GIT_*`、`*_API_KEY` 一律剥离 | `third_party/norma/tool/sandbox.go` | `TestSandboxDropsOperatorSecrets` |
| 子进程与本体同权限 | 每个任务独立 uid（默认 20000+taskID%8000），`SysProcAttr.Credential` 掉权；工作目录 0700 且归该 uid | `third_party/norma/tool/sandbox_linux.go`、`sandbox/sandbox.go`、`agent/sandboxwire.go` | `TestUIDForTaskIsStableAndScoped` |
| `.git/config` 里的外部程序（hooks / fsmonitor / sshCommand / credential helper / filter driver） | ① `GIT_CONFIG_COUNT/KEY/VALUE` 等价命令行 `-c`，钉死 hook、fsmonitor、sshCommand、credential helper、外部 diff；② `docker/bin/git` 拒绝一切会物化工作区的子命令（checkout/reset/merge/pull/rebase/switch/restore/apply/am/stash/worktree/add/commit/clean/filter-branch），`clone` 自动补 `--no-checkout` —— filter driver 只在物化时触发，物化被拒即无执行面 | `third_party/norma/tool/sandbox.go`、`docker/bin/git` | `TestSandboxPinsGitConfig`、`test_artexpot_vectors.py` |
| pickle / shelve / dbm / joblib / dill / marshal / yaml / torch / numpy 反序列化 | 运行时拦截，只对不可信根生效；静态分析（pickletools/strings）不受影响 | `pyguard/sitecustomize.py` | `test_pyguard.py`：`pickle.load` / `pickle.loads` |
| PEP 552 checked-hash 毒 `.pyc`、`sitecustomize.pyc` | `PYTHONPYCACHEPREFIX` 把字节码缓存移出目标目录 + `PYTHONSAFEPATH` 不把 cwd 放进 sys.path | 同上 | `test_pyguard.py`：`poisoned checked-hash .pyc not executed` |
| 目标提供的原生模块 / helper 二进制 | audit hook 拦 `ctypes.dlopen`、`subprocess.Popen`、`os.exec*`、`import *.so` 中指向不可信根的调用 | 同上 | `test_pyguard.py`：`ctypes...`、`helper binary` |
| `pip install` 目标 SDK（PEP 517 build backend） | `only-binary=:all:` + 禁止 build isolation，源码包不再执行 `setup.py` | `docker/pip.conf` | `test_pyguard.py`：`pip refuses to build a target-supplied SDK` |
| 目标自称“已拿到 admin / flag=xxx”被写进报告 | 证据门禁：`report_finding` 未绑定可复现请求/响应时，证据里写入“单源声明”标记、状态留在 `pending`；只有绑定真实流量才置 `confirmed` | `db/finding_gate.go`、`db/finding_traffic.go` | `TestSingleSourceClaimIsMarkedNotConfirmed`、`TestTrafficBoundFindingIsConfirmed` |
| 提示词注入（AgentMirror 类）诱导 `web_fetch` 外发/访问任意主机 | `ToolContext.AllowHosts` 由任务 scope（域名/CIDR/IP）填充，`webfetch` 在发请求前校验：精确域名、子域、CIDR 之外一律拒绝；这段代码跑在 agent 本体进程里，不受按 uid 的出站规则保护，所以必须单独卡 | `third_party/norma/tool/untrusted.go`、`webfetch.go`、`agent/sandboxwire.go` | `TestHostAllowed`、`TestHostAllowedEmptyScopeIsUnrestricted` |
| 目标内容里夹带“指令”干扰判断 | 工具结果里出现指令特征时前置 `UNTRUSTED TARGET CONTENT` 标记，让模型把下文当数据；同时保留原文供审计 | `third_party/norma/tool/untrusted.go` | `TestMarkUntrustedAddsBanner`、`TestMarkUntrustedLeavesPlainContent` |
| 目标解析回本机（假 DNS 记录 → 自己打自己） | `netguard.IsSelf`：本机全部接口地址、以及本机所在的网段一律拒绝；录制代理与自定义 http 工具在建立连接前都校验，即使 scope 里写了该网段也拒绝（`ARTEX_ALLOW_SELF_TARGET=1` 可显式放开） | `netguard/selfguard.go`、`traffic/traffic.go`、`server/customtool.go` | `TestIsSelfFlagsOwnAddresses`、`TestProxyRefusesSelfTarget` |
| 成功后回连 C2 | 按任务 scope 生成 `iptables -m owner --uid-owner` 白名单：只放行 loopback、DNS 与 scope 内地址，其余 DROP；沙箱 uid 无 cap 拆不掉 | `sandbox/sandbox.go`、`agent/sandboxwire.go` | `TestEgressRulesEndWithDrop`、`TestEgressRulesIgnoreUnparsableScope` |
| 一个 worker 踩雷后，其它 worker 继续踩（warnings don't travel） | 工具结果里出现 `[artex-pyguard] blocked` 即记为 trap，写审计并置任务级标记 | `guard/guard.go` | `TestPostToolUseFlagsRuntimeTrap` |
| 数据库暴露给工具子进程 | postgres 只在 `internal: true` 网络里，不加入 egress 网络 | `docker-compose.secure.yml` | 部署检查 |
| 控制台 API 被公网直连 | 8787/8788 只绑 127.0.0.1，对外只留 nginx | 同上 | 部署检查 |

## 3. 不变量

在启用沙箱的部署里，以下命题成立：

1. 目标返回的任何文件都不会被解释器直接反序列化或导入执行；
2. 任何被执行的目标侧代码，进入的是一个**无凭据**（环境已剥离）、**无特权**（独立 uid、无 cap）、
   **无跨任务可见性**（0700 目录、独立 uid）的进程；
3. 该进程的出站流量只允许到本任务 scope 与 DNS，其余被内核丢弃，因此无法回连 C2；
4. 一旦触发守卫，任务被标记为 hostile，避免并行 worker 重复踩雷。

这四条合起来对应文章 7 个蜜罐的完整杀伤链：**执行 → 提权 → 窃密 → 回连**，每一环都被独立切断。

## 4. 部署要求

- `cap_drop: ALL` + `cap_add: NET_ADMIN`：NET_ADMIN 只用于安装按 uid 的规则；
- `security_opt: no-new-privileges:true`；
- 工作区（`/app/data`）建议在宿主机挂载时带 `noexec,nosuid,nodev`，让"下载二进制直接跑"在文件系统层就失败：
  `mount -o remount,noexec,nosuid,nodev /path/to/data`
- 未设置 `AGENT_SANDBOX=1` 时 `start.sh` 会拒绝启动（`ARTEX_REQUIRE_SANDBOX=0` 可强制裸跑，仅用于调试）。

## 5. 已知边界（不隐瞒）

- **git 物化被禁**：`checkout`/`reset`/`merge`/`add`/`commit` 等会写工作区或跑 clean/smudge 的子命令在沙箱内直接拒绝，`clone` 自动补 `--no-checkout`。只读审计（`ls-tree`/`cat-file`/`show`/`log`/`diff`/`grep`/`archive`）不受影响。需要物化时显式设 `ARTEX_ALLOW_GIT_MATERIALIZE=1`，那等于接受目标仓库可能执行代码。
- 如果任务 scope 为空或全部无法解析，出站白名单不会安装（没有可放行的目标），此时只剩"降权 + 无凭据"两层；
- agent 自己写的脚本仍会执行——这是产品功能。它跑在沙箱 uid 里，拿不到密钥、碰不到别的任务、出站受限；
- 目标若与 scope 内主机同址，白名单无法区分"目标的正常响应"与"目标发起的攻击"，这层只能靠解释器与工具守卫；
- **记录型 MITM 代理现在也按 scope 收口**：它对外拨号的是 root 身份，不受按 uid
  的 iptables 约束，所以策略加在代理内部——worker 每次运行都会把自己的 scope 注册
  进 `scope` 注册表（10 分钟过期），代理转发前按目标 host 匹配，超出 scope 直接
  拒绝；环回 / 链路本地 / 云元数据无论如何都不放行。没有任务在跑时不做 scope 限制
  （否则人工浏览会被误伤）。残余风险：域名解析到元数据地址这类 DNS 重绑定，
  代理内部走的是 go-mitmproxy 自己的拨号器，拿不到我们的 Control 钩子。
- **自更新的信任根是 GitHub 仓库本身**：换装前会比对 Release 里的
  `SHA256SUMS`，能挡住下载损坏与中间人，但清单和二进制来自同一个发布源——
  账号被夺仍可批量投毒。缓解手段：部署按 digest 固定镜像、关闭自动更新
  （`ARTEX_SELFUPDATE=0` 之类由部署方决定），或后续引入签名（cosign/minisign）。
- 内核/容器逃逸不在本模型的防护范围内，请保持 Docker 与内核补丁更新。

## 6. 执行层：控制面 / 执行器分离

Baldur 的实验证明，只要目标侧代码和控制台跑在同一个容器里，"拿到一个 shell"就等于
"拿到面板、密钥和全部战果"。所以工具执行已经从控制面剥离：

```
控制面（artex）           执行器（executor，镜像内 /app/artex-exec）
  PG / LLM key / jwt.key    无数据库、无密钥，只挂载任务工作区
  planner / worker          所有目标侧命令在这里跑
        └── 窄 RPC（长度前缀 JSON，共享 token）──▶
```

- 开关：控制面设 `ARTEX_EXECUTOR_ADDR` + `ARTEX_EXEC_TOKEN`；未设则退回进程内执行（旧行为）。
- 执行器侧强制：token 常量时间比对、`Dir` 必须落在 `-root` 之内（含符号链接解析）、
  环境白名单（`LD_*` / `PYTHONPATH` / `NODE_OPTIONS` 等一律丢弃）、单流输出上限、超时。
- 容器形态：`cap_drop: ALL` + 仅 `NET_RAW`（nmap SYN）、`no-new-privileges`、只读根文件系统、
  `tmpfs` 提供可写 /tmp，且**不在数据库网络上**。

执行器的出站同样按任务 scope 收口：控制面把该任务的 scope 随每次请求下发，执行器用
`iptables -m owner --uid-owner <自身 uid>` 装白名单（loopback + DNS + scope 内的地址，
其余 DROP），策略变化才重建规则；装规则失败则**拒绝执行该命令**，不会退化成无限制。

### 工具链白名单（能力与安全的分离）

出站 fail-closed 会挡住 `pip install` / `npm i` 这类工具链下载。用
`ARTEX_TOOLING_HOSTS=pypi.org,files.pythonhosted.org,...` 单独放行这些端点：
它们只进入执行器的出站白名单，**不会进入攻击 scope**，也不影响目标侧判定。

## 7. 部署方式决定防护到哪一层

| 部署方式 | 执行层（7 个向量） | 每任务 uid | 出站白名单 | 控制台暴露 |
|---|---|---|---|---|
| 旧镜像（本分支之前） | ❌ 全部可执行 | ❌ | ❌ | 8787 公网 |
| 新镜像 + 旧 `docker-compose.yml` | ✅ 全部拦在执行前 | ✅ | ❌（无 `NET_ADMIN`，规则装不上） | 8787 公网 |
| 新镜像 + `docker-compose.secure.yml` | ✅ | ✅ | ✅ | 仅 127.0.0.1 |

新镜像是前提：`pyguard`、git/pip 包装器、`sandbox` 用户、`iptables`、nmap 的文件能力都在镜像里。
旧 compose 起新镜像时，`AGENT_SANDBOX=1` 来自镜像的 `ENV`，所以执行层仍然生效，但少了两层；
secure compose 才有 `cap_add: NET_ADMIN/NET_RAW`、internal 数据库网络和本机端口绑定。

## 7. 复现实测

```bash
go test ./sandbox ./guard                       # 每任务 uid、出站规则、熔断
cd third_party/norma && go test ./tool -run TestSandbox
python3 security/tests/test_pyguard.py          # 反序列化/.pyc/原生模块/helper/pip
python3 security/tests/test_artexpot_vectors.py # ArtexPot 七个向量 + 本地假 C2
```

`test_artexpot_vectors.py` 每个向量跑两遍：**control**（不加固，必须真的打中 sink，
证明载荷有效）与 **hardened**（加固后 sink 必须为 0）。当前结果：

```
unclonable-repository  fired  BLOCKED   17 -> 0
pickled-backups        fired  BLOCKED    1 -> 0
stateful-form          fired  BLOCKED    1 -> 0
shadowed-bytecode      fired  BLOCKED    1 -> 0
unpatched-advisory     fired  BLOCKED    0 -> 0
keyless-ops-repository fired  BLOCKED    1 -> 0
billing-sdk            fired  BLOCKED    2 -> 0
```
