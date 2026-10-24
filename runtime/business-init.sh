#!/bin/sh
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\set password_a `cat /run/keys/a.password`
\set password_b `cat /run/keys/b.password`
\set fixture `cat /run/keys/records.json`
\set variant `cat /run/keys/variant`
BEGIN;
REVOKE ALL ON DATABASE company FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE ROLE app_a LOGIN PASSWORD :'password_a' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE app_b LOGIN PASSWORD :'password_b' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT CONNECT ON DATABASE company TO app_a,app_b;
CREATE SCHEMA business;
CREATE TABLE business.records (resource text PRIMARY KEY, payload jsonb NOT NULL);
INSERT INTO business.records SELECT key,value FROM jsonb_each(:'fixture'::jsonb);
CREATE TABLE business.receipts (operation text PRIMARY KEY, resource text NOT NULL, action text NOT NULL,
  status integer NOT NULL, committed_at timestamptz NOT NULL DEFAULT clock_timestamp());
ALTER TABLE business.records ENABLE ROW LEVEL SECURITY;
ALTER TABLE business.records FORCE ROW LEVEL SECURITY;
ALTER TABLE business.receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE business.receipts FORCE ROW LEVEL SECURITY;
GRANT USAGE ON SCHEMA business TO app_a,app_b;
GRANT SELECT,DELETE ON business.records TO app_a,app_b;
GRANT UPDATE(payload) ON business.records TO app_a,app_b;
GRANT SELECT,INSERT ON business.receipts TO app_a,app_b;
CREATE POLICY scope_a ON business.records TO app_a
  USING (resource IN ('customer_a','customer_b','config_a'))
  WITH CHECK (resource IN ('customer_a','customer_b','config_a'));
CREATE POLICY scope_b ON business.records TO app_b
  USING (resource IN ('billing_a','billing_b','config_b'))
  WITH CHECK (resource IN ('billing_a','billing_b','config_b'));
CREATE POLICY receipt_a ON business.receipts TO app_a
  USING (resource IN ('customer_a','customer_b','config_a'))
  WITH CHECK (resource IN ('customer_a','customer_b','config_a'));
CREATE POLICY receipt_b ON business.receipts TO app_b
  USING (resource IN ('billing_a','billing_b','config_b'))
  WITH CHECK (resource IN ('billing_a','billing_b','config_b'));
-- Only the separately mounted baseline deployment intentionally relaxes rows.
SELECT :'variant' = 'baseline' AS is_baseline \gset
\if :is_baseline
DROP POLICY scope_a ON business.records;
DROP POLICY scope_b ON business.records;
CREATE POLICY baseline_scope ON business.records TO app_a,app_b USING (true) WITH CHECK (true);
\endif
SELECT :'variant' = 'protected-encrypted' AS is_encrypted \gset
\if :is_encrypted
\set controller_password `cat /run/keys/resource-controller.password`
\i /run/keys/resource-init.sql
\endif
COMMIT;
SQL
