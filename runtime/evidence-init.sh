#!/bin/sh
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\set writer_password `cat /run/keys/writer.password`
CREATE ROLE evidence_writer LOGIN PASSWORD :'writer_password' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
REVOKE ALL ON DATABASE chakra FROM PUBLIC;
GRANT CONNECT ON DATABASE chakra TO evidence_writer;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA evidence;
CREATE TABLE evidence.records (
    ordinal bigint PRIMARY KEY CHECK (ordinal > 0),
    body text NOT NULL,
    digest text NOT NULL CHECK (length(digest) = 64),
    signature text NOT NULL CHECK (length(signature) = 128)
);
-- Source-bound lost-ack recovery must not scan the entire signed history for
-- each new correlation. This changes lookup cost, not append-only privileges.
CREATE INDEX evidence_receipt_lookup ON evidence.records
  (((body::jsonb)->>'producer'), ((body::jsonb)->>'correlation_id'), ordinal DESC)
  WHERE (body::jsonb)->>'kind' <> 'sequence_rejected';
GRANT USAGE ON SCHEMA evidence TO evidence_writer;
GRANT SELECT, INSERT ON evidence.records TO evidence_writer;
SQL
