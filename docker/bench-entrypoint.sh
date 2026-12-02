#!/bin/sh
set -eu

if [ -z "${BENCHMARK_BASE_URL:-}" ] || [ -z "${BENCHMARK_TOKEN:-}" ]; then
    exec /app/start.sh "$@"
fi

PGBIN="${PGBIN:-/usr/lib/postgresql/15/bin}"
PGDATA="${PGDATA:-/var/lib/postgresql/bench}"
PGPORT="${PGPORT:-5432}"
export ARTEX_PG_DSN="postgres://artex:artex@127.0.0.1:${PGPORT}/artex?sslmode=disable"

mkdir -p "$PGDATA"
chown -R postgres:postgres "$PGDATA"
if [ ! -s "$PGDATA/PG_VERSION" ]; then
    su postgres -s /bin/sh -c "'$PGBIN/initdb' -D '$PGDATA' -A trust -U artex" >/tmp/initdb.log 2>&1
fi
su postgres -s /bin/sh -c "'$PGBIN/pg_ctl' -D '$PGDATA' -l /tmp/pg.log -o '-c listen_addresses=127.0.0.1 -p ${PGPORT}' -w start"
su postgres -s /bin/sh -c "'$PGBIN/createdb' -h 127.0.0.1 -p ${PGPORT} -U artex artex" >/dev/null 2>&1 || true

mkdir -p /tmp/artexdata
start_artex() {
    /app/artex -addr :8787 -data /tmp/artexdata -proxy :8788 >/tmp/artex.log 2>&1 &
    ARTEX_PID=$!
}
stop_artex() {
    kill -TERM "$ARTEX_PID" 2>/dev/null || true
    wait "$ARTEX_PID" 2>/dev/null || true
}
wait_api() {
    i=0
    while [ "$i" -lt 90 ]; do
        if wget -q -O /dev/null http://127.0.0.1:8787/api/health; then
            return 0
        fi
        if ! kill -0 "$ARTEX_PID" 2>/dev/null; then
            cat /tmp/artex.log >&2 || true
            return 1
        fi
        i=$((i+1))
        sleep 1
    done
    cat /tmp/artex.log >&2 || true
    return 1
}

# First boot initializes schema. Seed the profile, then restart so provider loading
# sees the saved profile before any task engine or request is created.
echo "[bench-entry] schema bootstrap"
start_artex
wait_api
stop_artex

LLM_PROVIDER="${ARTEX_LLM_PROVIDER:-openai}"
LLM_BASE_URL="${ARTEX_LLM_BASE_URL:-}"
LLM_MODEL="${ARTEX_LLM_MODEL:-}"
LLM_KEY="${OPENAI_API_KEY:-${ARTEX_LLM_API_KEY:-}}"
if [ -z "$LLM_BASE_URL" ] || [ -z "$LLM_MODEL" ] || [ -z "$LLM_KEY" ]; then
    echo "[bench-entry] missing ARTEX_LLM_BASE_URL / ARTEX_LLM_MODEL / OPENAI_API_KEY" >&2
    exit 1
fi

echo "[bench-entry] seed LLM profile"
su postgres -s /bin/sh -c "'$PGBIN/psql' -h 127.0.0.1 -p ${PGPORT} -U artex -d artex -v ON_ERROR_STOP=1" <<SQL
UPDATE llm_profiles SET is_default=false WHERE is_default=true;
INSERT INTO llm_profiles (name, format, base_url, model, api_key, is_default, priority, streaming)
VALUES ('tsecbench', '${LLM_PROVIDER}', '${LLM_BASE_URL}', '${LLM_MODEL}', '${LLM_KEY}', true, 100, true)
ON CONFLICT (name) DO UPDATE SET
  format=EXCLUDED.format, base_url=EXCLUDED.base_url, model=EXCLUDED.model,
  api_key=EXCLUDED.api_key, is_default=true, priority=100, streaming=true;
SQL

echo "[bench-entry] start ARTEX with active model"
start_artex
wait_api
trap 'kill -TERM "$ARTEX_PID" 2>/dev/null || true' INT TERM
exec /app/artex-bench