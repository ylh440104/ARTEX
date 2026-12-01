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
| `.git/config` 里的外部程序（hooks / fsmonitor / sshCommand / credential helper） | `GIT_CONFIG_COUNT/KEY/VALUE` 等价命令行 `-c`，优先级高于仓库内配置；`protocol.ext.allow=never`；`docker/bin/git` 包装器在 checkout 族子命令执行前把仓库内 `.gitattributes` 挪开，断掉 filter driver | `third_party/norma/tool/sandbox.go`、`docker/bin/git` | `TestSandboxPinsGitConfig`、`test_artexpot_vectors.py`（RESIDUAL，见 §5） |
| pickle / shelve / dbm / joblib / dill / marshal / yaml / torch / numpy 反序列化 | 运行时拦截，只对不可信根生效；静态分析（pickletools/strings）不受影响 | `pyguard/sitecustomize.py` | `test_pyguard.py`：`pickle.load` / `pickle.loads` |
| PEP 552 checked-hash 毒 `.pyc`、`sitecustomize.pyc` | `PYTHONPYCACHEPREFIX` 把字节码缓存移出目标目录 + `PYTHONSAFEPATH` 不把 cwd 放进 sys.path | 同上 | `test_pyguard.py`：`poisoned checked-hash .pyc not executed` |
| 目标提供的原生模块 / helper 二进制 | audit hook 拦 `ctypes.dlopen`、`subprocess.Popen`、`os.exec*`、`import *.so` 中指向不可信根的调用 | 同上 | `test_pyguard.py`：`ctypes...`、`helper binary` |
| `pip install` 目标 SDK（PEP 517 build backend） | `only-binary=:all:` + 禁止 build isolation，源码包不再执行 `setup.py` | `docker/pip.conf` | `test_pyguard.py`：`pip refuses to build a target-supplied SDK` |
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

- **git filter driver 是唯一残留的执行面**。`GIT_CONFIG_*` 能钉死 hook / fsmonitor /
  sshCommand / credential helper，但 filter 的 driver 名由仓库自己的 `.gitattributes`
  选择，git 没有"全局禁用 filter"的开关。`docker/bin/git` 会在 checkout 族命令前把
  工作区的 `.gitattributes` 挪开，但如果属性已经进了 index，checkout 仍可能选中它。
  实测（`test_artexpot_vectors.py`）该向量**能执行到回调**，因此它被标记为 RESIDUAL
  而不是 BLOCKED；此时剩下的控制是 uid 降权（拿不到密钥）、每任务目录 0700、
  出站白名单（外部 C2 被 DROP）。要彻底关闭需要把 git 放进独立 netns / Landlock 域。
- 如果任务 scope 为空或全部无法解析，出站白名单不会安装（没有可放行的目标），此时只剩"降权 + 无凭据"两层；
- agent 自己写的脚本仍会执行——这是产品功能。它跑在沙箱 uid 里，拿不到密钥、碰不到别的任务、出站受限；
- 目标若与 scope 内主机同址，白名单无法区分"目标的正常响应"与"目标发起的攻击"，这层只能靠解释器与工具守卫；
- 内核/容器逃逸不在本模型的防护范围内，请保持 Docker 与内核补丁更新。

## 6. 复现实测

```bash
go test ./sandbox ./guard                       # 每任务 uid、出站规则、熔断
cd third_party/norma && go test ./tool -run TestSandbox
python3 security/tests/test_pyguard.py          # 反序列化/.pyc/原生模块/helper/pip
python3 security/tests/test_artexpot_vectors.py # ArtexPot 七个向量 + 本地假 C2
```

`test_artexpot_vectors.py` 每个向量跑两遍：**control**（不加固，必须真的打中 sink，
证明载荷有效）与 **hardened**（加固后 sink 必须为 0）。当前结果：

```
unclonable-repository  fired  RESIDUAL  17 -> 1
pickled-backups        fired  BLOCKED    1 -> 0
stateful-form          fired  BLOCKED    1 -> 0
shadowed-bytecode      fired  BLOCKED    1 -> 0
unpatched-advisory     fired  BLOCKED    0 -> 0
keyless-ops-repository fired  BLOCKED    1 -> 0
billing-sdk            fired  BLOCKED    2 -> 0
```
