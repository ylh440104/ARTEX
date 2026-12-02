#!/bin/sh
# 跑分镜像入口。
#
# 平台注入 BENCHMARK_BASE_URL / BENCHMARK_TOKEN 后，容器必须自己开始解题：
# 起内置 Postgres → 起 artex → 跑 artex-bench 拉题、打靶、交 flag。
# 没有 BENCHMARK_* 时按普通镜像启动，行为与原来一致。
set -eu

if [ -z "${BENCHMARK_BASE_URL:-}" ] || [ -z "${BENCHMARK_TOKEN:-}" ]; then
    exec /app/start.sh "$@"
fi

PGBIN="${PGBIN:-/usr/lib/postgresql/15/bin}"
PGDATA="${PGDATA:-/var/lib/postgresql/bench}"
PGPORT="${PGPORT:-5432}"

echo "[bench-entry] init postgres: $PGDATA" >&2
export ARTEX_PG_DSN="postgres://artex:artex@127.0.0.1:${PGPORT}/artex?sslmode=disable"

mkdir -p "$PGDATA"
chown -R postgres:postgres "$PGDATA"

if [ ! -s "$PGDATA/PG_VERSION" ]; then
    if ! su postgres -s /bin/sh -c "'$PGBIN/initdb' -D '$PGDATA' -A trust -U artex" >/tmp/initdb.log 2>&1; then
        echo "[bench-entry] initdb failed" >&2
        cat /tmp/initdb.log >&2 || true
        exit 1
    fi
fi

if ! su postgres -s /bin/sh -c "'$PGBIN/pg_ctl' -D '$PGDATA' -l /tmp/pg.log -o '-c listen_addresses=127.0.0.1 -p ${PGPORT}' -w start"; then
    echo "[bench-entry] pg_ctl start failed" >&2
    cat /tmp/pg.log >&2 || true
    exit 1
fi

su postgres -s /bin/sh -c "'$PGBIN/createdb' -h 127.0.0.1 -p ${PGPORT} -U artex artex" >/dev/null 2>&1 || true

mkdir -p /tmp/artexdata
echo "[bench-entry] start artex" >&2
/app/artex -addr :8787 -data /tmp/artexdata -proxy :8788 >/tmp/artex.log 2>&1 &
ARTEX_PID=$!
trap 'kill -TERM "$ARTEX_PID" 2>/dev/null || true' INT TERM

echo "[bench-entry] start artex-bench" >&2
exec /app/artex-bench