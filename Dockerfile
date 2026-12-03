# syntax=docker/dockerfile:1
#
# 运行镜像（不在镜像里编译）：只装常用工具，放入**预编译好的 Linux 单二进制**。
# 二进制由 CI 的 binaries job 交叉编译（纯 Go、无 QEMU），按目标架构放在
# 构建上下文的 dist/<TARGETARCH>/artex。这样多架构构建时 arm64 只需模拟 apt 层，
# 不再模拟 Next/Go 编译，速度快得多。
#
# 本地手动构建镜像时，先自行准备二进制：
#   cd web && npm run build:static && cd ..
#   cp -r web/out server/webui/dist
#   CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/artex ./cmd/artex
#   docker build -t artex:local .
FROM python:3.12-slim-bookworm
ARG TARGETARCH
# 常用工具：ripgrep / curl / vim，加一批 recon 常备件（按需增删）。
# Node 从 NodeSource 装 20.x：bookworm 自带的 apt nodejs 是 18，Playwright 要求 >=20。
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip iptables libcap2-bin \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
    && curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*
# 预装 Playwright MCP 与 CLI（全局），运行时不再 npx 联网下载。
# @playwright/mcp：browser MCP 直接 `npx @playwright/mcp`（已全局装好，无需 -y/@latest）。
# @playwright/cli：提供 playwright-cli，装完顺带 --help 验证可执行。
# 再装 playwright（提供浏览器管理），装完用 --with-deps 预置 chromium 及其系统依赖，
# 这样容器内 MCP/CLI 首次启动即可用，不再联网下载浏览器。
RUN npm install -g @playwright/mcp@latest @playwright/cli@latest playwright@latest \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
# 工具包装器：真实 git/pip 挪到 /usr/lib/artex，/usr/bin 下换成拦截版。
# git：目标仓库用 .gitattributes 选 filter driver 时，先把属性文件挪开再执行
#   会物化工作区的子命令（git 没有全局禁用 filter 的开关）。
# pip：only-binary 不管本地目录，这里直接拒绝本地来源的安装。
RUN set -eux; mkdir -p /usr/lib/artex; \
    if [ -x /usr/bin/git ]; then mv /usr/bin/git /usr/lib/artex/git.real; fi; \
    if [ -x /usr/local/bin/pip3 ]; then mv /usr/local/bin/pip3 /usr/lib/artex/pip.real; fi; \
    rm -f /usr/local/bin/pip
COPY docker/bin/git /usr/bin/git
COPY docker/bin/pip /usr/local/bin/pip3
COPY docker/bin/pip /usr/local/bin/pip
RUN chmod 755 /usr/bin/git /usr/local/bin/pip3 /usr/local/bin/pip
# 攻击工具 UA 包装：蓝队把 nuclei/sqlmap/ffuf 等 UA 记为 50 分（叠加突发即过阈值），
# 这里只做“未显式指定时补浏览器 UA”，显式 UA 原样透传。ARTEX_UA_SHIM=off 可关。
COPY docker/bin/ua-shim /opt/artex-ua-shim
COPY docker/install-ua-shim.sh /opt/install-ua-shim.sh
RUN chmod 755 /opt/artex-ua-shim /opt/install-ua-shim.sh \
    && /opt/install-ua-shim.sh || true
# 注意：运行镜像里没有 Go 工具链，不在这里安装 nuclei/ffuf。
# 它们由部署方自行装入（或在 Dockerfile.bench 里加），启动时再由
# install-ua-shim.sh 自动包装成带浏览器 UA 的 shim。
# 沙箱 uid 没有特权，但 SYN 扫描仍需要 raw socket：只给 nmap 这一个二进制
# 文件能力，而不是把 CAP_NET_RAW 留在每个子进程上。
RUN setcap cap_net_raw+ep /usr/bin/nmap 2>/dev/null || true
# 沙箱身份：ARTEX 本体仍是 root（绑定端口、写 /app/data、读 jwt.key），
# 但它替目标执行的一切命令都掉到 uid 10001。目标代码因此读不到 /proc/1/environ、
# 读不到 /app/jwt.key，也没有任何 capability 可以爬回来。
RUN groupadd -g 10001 sandbox \
    && useradd -u 10001 -g 10001 -M -d /tmp -s /bin/bash sandbox \
    && mkdir -p /opt/artex \
    && chmod 755 /opt/artex
# Python 运行时守卫（反序列化 / .pyc / 原生模块）与 pip 硬化配置。
COPY pyguard/ /opt/artex/pyguard/
COPY docker/pip.conf /etc/pip.conf
# 预编译好的对应架构二进制（dist/amd64/artex 或 dist/arm64/artex）
COPY dist/${TARGETARCH}/artex /app/artex
# 守护启动脚本：进程退出后按退出码决定是否重新拉起，页面一键更新靠它完成换装。
# 它同时负责把 SIGTERM 转发给 artex —— docker stop 只把信号发给 PID 1，
# 不转发的话 artex 收不到、做不了优雅关闭，10 秒后被 SIGKILL 硬杀。
COPY start.sh /app/start.sh
RUN chmod +x /app/artex /app/start.sh
COPY skills/ /app/skills/
# 沙箱默认开启：目标数据是不可信输入，工具命令不能以 root 处理它。
ENV AGENT_SANDBOX=1 \
    AGENT_SANDBOX_UID=10001 \
    AGENT_SANDBOX_GID=10001 \
    AGENT_SANDBOX_HOME=/tmp \
    AGENT_SANDBOX_UNTRUSTED_ROOTS=/app/data/tasks
# data/（SQLite + jwt.key）持久化点
VOLUME ["/app/data"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
