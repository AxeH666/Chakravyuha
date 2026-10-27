#!/bin/sh
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\set session_password `cat /run/keys/session.password`
\set fixture `cat /run/keys/session-fixtures.json`
CREATE ROLE session_service LOGIN PASSWORD :'session_password' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
GRANT CONNECT ON DATABASE chakra TO session_service;
CREATE SCHEMA sessions;
CREATE TABLE sessions.principals (
  id text PRIMARY KEY, bootstrap_digest text UNIQUE NOT NULL, role text NOT NULL,
  enabled boolean NOT NULL DEFAULT true, epoch bigint NOT NULL DEFAULT 1
);
CREATE TABLE sessions.families (
  id text PRIMARY KEY, principal text NOT NULL REFERENCES sessions.principals(id),
  principal_epoch bigint NOT NULL, epoch bigint NOT NULL, state text NOT NULL,
  expires_at timestamptz NOT NULL
);
CREATE TABLE sessions.credentials (
  digest text PRIMARY KEY, csrf_digest text NOT NULL, id text UNIQUE NOT NULL,
  family text NOT NULL REFERENCES sessions.families(id), epoch bigint NOT NULL,
  expires_at timestamptz NOT NULL, revoked boolean NOT NULL DEFAULT false, parent text
);
CREATE TABLE sessions.operations (
  id text PRIMARY KEY, family text NOT NULL REFERENCES sessions.families(id),
  epoch bigint NOT NULL, instance text NOT NULL, opened_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  closed_at timestamptz, resources jsonb NOT NULL DEFAULT '{}'
);
CREATE TABLE sessions.audit (
  sequence bigserial PRIMARY KEY, subject text NOT NULL, outcome text NOT NULL,
  status integer NOT NULL, action text NOT NULL, correlation_id text NOT NULL,
  context jsonb NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), receipt jsonb
);
CREATE TABLE sessions.delivery (singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton), next_sequence bigint NOT NULL);
CREATE INDEX session_audit_pending ON sessions.audit (sequence) WHERE receipt IS NULL;
INSERT INTO sessions.delivery VALUES (true,1);
INSERT INTO sessions.principals (id,bootstrap_digest,role)
SELECT key,value->>'digest',value->>'role' FROM jsonb_each(:'fixture'::jsonb);
GRANT USAGE ON SCHEMA sessions TO session_service;
GRANT SELECT,INSERT,UPDATE ON ALL TABLES IN SCHEMA sessions TO session_service;
GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA sessions TO session_service;
SQL
