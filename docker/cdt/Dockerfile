# cdt-tunnel 的最小运行镜像。
#
# cdt-tunnel 官方只发 Release 二进制（zip），没有 Dockerfile，也没有现成镜像。
# 这里在构建阶段下载 + 校验 + 提取，避免引用一个不存在的镜像名。
#
# 构建：
#   docker build -f docker/cdt/Dockerfile \
#     --build-arg CDT_RELEASE=sni-discovery-afb37b7 \
#     --build-arg CDT_ARCH=arm64 -t artex-cdt:arm64 .
#
# 已知差异：只有 arm64 包带 cdt_redir；amd64 包只有 cdt_cli / cdt_srv。

FROM debian:bookworm-slim AS fetch
ARG CDT_RELEASE=sni-discovery-afb37b7
ARG CDT_ARCH=amd64
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /tmp
RUN set -eux; \
    base="https://github.com/ylh440104/cdt-tunnel/releases/download/${CDT_RELEASE}"; \
    curl -fsSL -o core.zip "${base}/cdt-core-linux-${CDT_ARCH}.zip"; \
    curl -fsSL -o SHA256SUMS "${base}/SHA256SUMS"; \
    grep "cdt-core-linux-${CDT_ARCH}.zip" SHA256SUMS | sha256sum -c -; \
    mkdir -p /out; \
    unzip -o core.zip -d /out; \
    ls -lR /out

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# 逐个拷贝，缺失哪个都不会让构建失败（amd64 没有 cdt_redir）。
COPY --from=fetch /out/ /usr/local/bin/
RUN set -eux; \
    chmod 755 /usr/local/bin/cdt_*; \
    ls -l /usr/local/bin/cdt_*
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/cdt_cli"]
CMD ["-h"]