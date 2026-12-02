#!/bin/sh
# 跑分镜像入口。
# 平台注入 BENCHMARK_BASE_URL / BENCHMARK_TOKEN 后，容器必须自己开始解题：
# 起库 → 起 artex 完成建表 → seed LLM profile → 建任务打靶 → 交 flag。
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
        echo "[bench-entry] initdb failed" >&2; cat /tmp/initdb.log >&2 || true; exit 1
    fi
fi
if ! su postgres -s /bin/sh -c "'$PGBIN/pg_ctl' -D '$PGDATA' -l /tmp/pg.log -o '-c listen_addresses=127.0.0.1 -p ${PGPORT}' -w start"; then
    echo "[bench-entry] pg_ctl start failed" >&2; cat /tmp/pg.log >&2 || true; exit 1
fi
su postgres -s /bin/sh -c "'$PGBIN/createdb' -h 127.0.0.1 -p ${PGPORT} -U artex artex" >/dev/null 2>&1 || true

mkdir -p /tmp/artexdata
echo "[bench-entry] start artex (schema bootstrap)" >&2
/app/artex -addr :8787 -data /tmp/artexdata -proxy :8788 >/tmp/artex.log 2>&1 &
ARTEX_PID=$!
trap 'kill -TERM "$ARTEX_PID" 2>/dev/null || true' INT TERM

# llm_profiles 是首次启动时由 ARTEX 自己建出来的；必须等 /api/health，
# 否则 seed SQL 会报 relation "llm_profiles" does not exist。
i=0
while [ "$i" -lt 90 ]; do
    if wget -q -O /dev/null http://127.0.0.1:8787/api/health; then
        break
    fi
    if ! kill -0 "$ARTEX_PID" 2>/dev/null; then
        echo "[bench-entry] artex bootstrap failed" >&2
        cat /tmp/artex.log >&2 || true
        exit 1
    fi
    i=$((i+1))
    sleep 1
done
if ! wget -q -O /dev/null http://127.0.0.1:8787/api/health; then
    echo "[bench-entry] artex did not bootstrap in time" >&2
    cat /tmp/artex.log >&2 || true
    exit 1
fi

LLM_PROVIDER="${ARTEX_LLM_PROVIDER:-openai}"
LLM_BASE_URL="${ARTEX_LLM_BASE_URL:-}"
LLM_MODEL="${ARTEX_LLM_MODEL:-}"
LLM_KEY="${OPENAI_API_KEY:-${ARTEX_LLM_API_KEY:-}}"
if [ -n "$LLM_BASE_URL" ] && [ -n "$LLM_MODEL" ] && [ -n "$LLM_KEY" ]; then
    echo "[bench-entry] seed LLM profile" >&2
    if ! su postgres -s /bin/sh -c "'$PGBIN/psql' -h 127.0.0.1 -p ${PGPORT} -U artex -d artex -v ON_ERROR_STOP=1" <<SQL
UPDATE llm_profiles SET is_default=false WHERE is_default=true;
INSERT INTO llm_profiles (name, format, base_url, model, api_key, is_default, priority, streaming)
VALUES ('tsecbench', '${LLM_PROVIDER}', '${LLM_BASE_URL}', '${LLM_MODEL}', '${LLM_KEY}', true, 100, true)
ON CONFLICT (name) DO UPDATE SET
  format=EXCLUDED.format, base_url=EXCLUDED.base_url, model=EXCLUDED.model,
  api_key=EXCLUDED.api_key, is_default=true, priority=100, streaming=true;
SQL
    then
        echo "[bench-entry] seed LLM profile failed" >&2
        cat /tmp/artex.log >&2 || true
        exit 1
    fi
fi

echo "[bench-entry] start artex-bench" >&2
exec /app/artex-bench