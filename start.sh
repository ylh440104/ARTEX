#!/bin/sh
# ARTEX 守护启动脚本（Linux / macOS / Docker ENTRYPOINT）
#
# 用法：
#   ./start.sh                       前台运行（Ctrl-C 停止）
#   nohup ./start.sh >artex.log 2>&1 &   后台常驻
#   ./start.sh -addr :9000           额外参数原样透传给 artex
#
# 它只做一件事：把 artex 跑起来，进程退出后按退出码决定要不要再拉起。
#
#   0      用户正常停止        → 退出循环
#   75     程序请求重启        → 立刻重跑（页面点了"一键更新"或"回滚"）
#   其他   崩溃                → 退避后重跑（1→2→4…最多 60 秒）
#
# 刻意不在这里做下载、SHA256 校验或换装：那些逻辑在 sh 和 bat 上要写两套，
# 而它们恰恰是最不能出错的一环——一旦换上跑不起来的二进制，本脚本会忠实地
# 反复拉起它，用户只能上机器手工救。所以校验/换装全部留在 Go 里（selfupdate 包），
# 由 artex 自己在启动时完成，脚本保持傻瓜化。
set -u

cd "$(dirname "$0")" || exit 1

BIN=./artex
[ -x "$BIN" ] || { echo "[artex] 找不到可执行文件 $BIN" >&2; exit 1; }
# 启动时把已装的攻击工具换成 UA 包装器：蓝队检测器按工具 UA 记 50 分，
# 叠加突发即过阈值触发 tarpit。未装的工具跳过；ARTEX_UA_SHIM=off 可关。
if [ -x /opt/install-ua-shim.sh ] && [ "${ARTEX_UA_SHIM:-on}" != "off" ]; then
	/opt/install-ua-shim.sh || true
fi

# 工具子进程沙箱：默认开启（镜像里把 AGENT_SANDBOX 设为 1）。
# artex 本体仍以 root 运行（要绑定端口、写 /app/data、读 secrets），
# 但它替目标执行的一切命令都会掉到 uid 10001，读不到 jwt.key、
# 读不到 /proc/1/environ，也没有任何 capability 可以爬回来。
# 设 ARTEX_REQUIRE_SANDBOX=0 才能在缺省沙箱变量时启动。
umask 0002
if [ "${AGENT_SANDBOX:-0}" = "1" ]; then
	mkdir -p /tmp/.artex-pycache 2>/dev/null || true
	chmod 1777 /tmp/.artex-pycache 2>/dev/null || true
	# 任务目录给沙箱组写权限，并加 setgid 让 artex 新建的子目录自动继承组。
	if [ -d /app/data/tasks ]; then
		chgrp -R "${AGENT_SANDBOX_GID:-10001}" /app/data/tasks 2>/dev/null || true
		chmod -R g+rwX /app/data/tasks 2>/dev/null || true
		find /app/data/tasks -maxdepth 3 -type d -exec chmod g+s {} + 2>/dev/null || true
	fi
elif [ "${ARTEX_REQUIRE_SANDBOX:-1}" = "1" ]; then
	echo "[artex] 拒绝启动：AGENT_SANDBOX 未开启，工具命令会以 root 身份处理不可信目标数据" >&2
	echo "[artex] 如确认要裸跑，设 ARTEX_REQUIRE_SANDBOX=0" >&2
	exit 78
fi

RESTART_CODE=75
MAX_DELAY=60

child=0
stopping=0

# 转发停止信号给 artex 本体。
#
# Docker 下这是必需的：docker stop 只把 SIGTERM 发给 PID 1（也就是本脚本），
# 不会发给子进程。不转发的话 artex 收不到信号、做不了优雅关闭，10 秒后被 SIGKILL
# 硬杀，正在跑的任务直接断在半路。
forward() {
	stopping=1
	if [ "$child" -ne 0 ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
}
trap forward INT TERM

delay=1
while :; do
	"$BIN" "$@" &
	child=$!

	# 信号会打断 wait 并让它返回 >128。此时子进程其实还在做优雅关闭，
	# 必须再 wait 一次才能拿到它真正的退出码。
	wait "$child"
	code=$?
	if [ "$code" -gt 128 ]; then
		wait "$child"
		code=$?
	fi
	child=0

	if [ "$stopping" -eq 1 ]; then
		echo "[artex] 已停止"
		exit 0
	fi

	case "$code" in
		0)
			echo "[artex] 正常退出"
			exit 0
			;;
		"$RESTART_CODE")
			# 更新/回滚已就绪：重跑后 artex 会在启动时完成换装（见 selfupdate.Bootstrap）。
			echo "[artex] 请求重启（应用新版本）…"
			delay=1
			;;
		*)
			echo "[artex] 异常退出 (code=$code)，${delay}s 后重启" >&2
			sleep "$delay"
			delay=$((delay * 2))
			[ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY
			;;
	esac
done
