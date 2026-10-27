#!/bin/sh
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
ALTER TABLE sessions.audit ADD COLUMN IF NOT EXISTS context jsonb NOT NULL DEFAULT '{}';
SQL
