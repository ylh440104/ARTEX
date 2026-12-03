#!/bin/sh
# 把镜像里已安装的攻击工具换成 UA 包装器。
#
# 蓝队检测器给"攻击性工具 UA"记 50 分（nuclei/sqlmap/ffuf/dalfox/katana/bbot），
# 叠加一次突发就过阈值触发 tarpit。包装器在未显式指定 UA 时补浏览器 UA，
# 显式指定则原样透传。
#
# 未安装的工具跳过，不报错——镜像里装哪些工具是可裁剪的。
set -eu

REAL_DIR=/usr/lib/artex
SHIM_SRC=/opt/artex-ua-shim

mkdir -p "$REAL_DIR"

for tool in nuclei sqlmap ffuf dalfox katana httpx bbot; do
    path="$(command -v "$tool" 2>/dev/null || true)"
    [ -n "$path" ] || continue
    # 已经是软链（说明装过了）就跳过，重复执行保持幂等。
    if [ -L "$path" ]; then
        continue
    fi
    mv "$path" "$REAL_DIR/$tool.real"
    ln -sf "$SHIM_SRC" "$path"
    echo "[ua-shim] wrapped $tool -> $path"
done