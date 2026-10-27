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
-- LP-04 v1.2: durable authority inventory; bearer tokens are never stored.
CREATE TABLE sessions.crypto_handles (
  id text PRIMARY KEY CHECK (id ~ '^[a-f0-9]{32}$'),
  family text NOT NULL REFERENCES sessions.families(id), epoch bigint NOT NULL CHECK(epoch > 0),
  resource text NOT NULL CHECK(resource IN ('customer_a','customer_b','billing_a','billing_b','config_a','config_b')),
  action text NOT NULL CHECK(action IN ('encrypt','decrypt')),
  parent text NOT NULL CHECK(length(parent) BETWEEN 1 AND 256),
  accessor text CHECK(length(accessor) BETWEEN 1 AND 256),
  phase text NOT NULL CHECK(phase IN ('intent','active','retiring','closed')),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), closed_at timestamptz,
  CHECK ((phase='closed') = (closed_at IS NOT NULL)),
  CHECK (phase <> 'active' OR accessor IS NOT NULL)
);
CREATE INDEX crypto_handles_live_family ON sessions.crypto_handles(family,epoch,id) WHERE phase<>'closed';
CREATE INDEX crypto_handles_live_phase ON sessions.crypto_handles(phase,id) WHERE phase<>'closed';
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
-- LP-03: one finite live-lock read replaces four client round trips in the
-- guarded path. It runs as the caller (SECURITY INVOKER), so it adds no
-- privilege; it keeps the principal -> family lock order, judges expiry with
-- database time after the family lock wait, and raises SQLSTATE 28000 only
-- for a deniable credential state. CSRF binding stays in the caller.
CREATE FUNCTION sessions.lock_identity(p_digest text, p_exclusive boolean)
RETURNS TABLE (principal text, role text, session text, family text, epoch bigint, csrf_digest text)
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog
AS $function$
DECLARE
  v_principal text;
  v_family text;
  v_role text;
  v_enabled boolean;
  v_principal_epoch bigint;
  v_family_epoch bigint;
  v_family_principal_epoch bigint;
  v_family_state text;
  v_family_expires timestamptz;
  v_session text;
  v_credential_epoch bigint;
  v_credential_expires timestamptz;
  v_revoked boolean;
  v_csrf_digest text;
BEGIN
  SELECT c.family, f.principal INTO v_family, v_principal
    FROM sessions.credentials c
    JOIN sessions.families f ON f.id = c.family
   WHERE c.digest = p_digest;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'credential denied' USING ERRCODE = '28000';
  END IF;
  SELECT p.enabled, p.role, p.epoch INTO v_enabled, v_role, v_principal_epoch
    FROM sessions.principals p
   WHERE p.id = v_principal
     FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'credential denied' USING ERRCODE = '28000';
  END IF;
  IF p_exclusive THEN
    SELECT f.epoch, f.principal_epoch, f.state, f.expires_at
      INTO v_family_epoch, v_family_principal_epoch, v_family_state, v_family_expires
      FROM sessions.families f
     WHERE f.id = v_family
       FOR UPDATE;
  ELSE
    SELECT f.epoch, f.principal_epoch, f.state, f.expires_at
      INTO v_family_epoch, v_family_principal_epoch, v_family_state, v_family_expires
      FROM sessions.families f
     WHERE f.id = v_family
       FOR SHARE;
  END IF;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'credential denied' USING ERRCODE = '28000';
  END IF;
  SELECT c.id, c.epoch, c.expires_at, c.revoked, c.csrf_digest
    INTO v_session, v_credential_epoch, v_credential_expires, v_revoked, v_csrf_digest
    FROM sessions.credentials c
   WHERE c.digest = p_digest;
  IF NOT FOUND
     OR NOT v_enabled
     OR v_principal_epoch <> v_family_principal_epoch
     OR v_family_state <> 'active'
     OR v_family_expires <= clock_timestamp()
     OR v_credential_expires <= clock_timestamp()
     OR v_revoked
     OR v_credential_epoch <> v_family_epoch THEN
    RAISE EXCEPTION 'credential denied' USING ERRCODE = '28000';
  END IF;
  RETURN QUERY SELECT v_principal, v_role, v_session, v_family, v_family_epoch, v_csrf_digest;
END
$function$;
ALTER FUNCTION sessions.lock_identity(text, boolean) OWNER TO session_service;
REVOKE ALL ON FUNCTION sessions.lock_identity(text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sessions.lock_identity(text, boolean) TO session_service;
SQL
