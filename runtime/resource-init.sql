-- Applied only to the fresh encrypted protected deployment by its owner.
-- Apps keep scoped ciphertext reads, but effects and receipts require a real,
-- one-use controller grant checked inside the same PostgreSQL transaction.
CREATE ROLE resource_engine NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
CREATE ROLE resource_controller LOGIN PASSWORD :'controller_password'
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
GRANT CONNECT ON DATABASE company TO resource_controller;
-- Login SQL credentials are mounted only in the trusted finite executor when
-- Pressure Shield is enabled. Native limits also cap its aggregate connections
-- and spills. User-settable timeouts alone were not a compromised-app boundary.
ALTER ROLE app_a CONNECTION LIMIT 4;
ALTER ROLE app_b CONNECTION LIMIT 4;
ALTER ROLE resource_controller CONNECTION LIMIT 4;
ALTER ROLE app_a SET temp_file_limit='8MB';
ALTER ROLE app_b SET temp_file_limit='8MB';
ALTER ROLE app_a SET work_mem='1MB';
ALTER ROLE app_b SET work_mem='1MB';
GRANT USAGE ON SCHEMA business TO resource_engine,resource_controller;
REVOKE INSERT,UPDATE,DELETE ON business.records FROM app_a,app_b;
REVOKE UPDATE(payload) ON business.records FROM app_a,app_b;
REVOKE INSERT,UPDATE,DELETE ON business.receipts FROM app_a,app_b;
ALTER TABLE business.receipts ADD COLUMN payload_digest text;
CREATE TABLE business.capabilities (
  operation text PRIMARY KEY CHECK (operation ~ '^[a-f0-9]{32}$'),
  digest text NOT NULL CHECK (digest ~ '^[a-f0-9]{64}$'),
  family text NOT NULL CHECK (family ~ '^[a-f0-9]{32}$'),
  app_role text NOT NULL CHECK (app_role IN ('app_a','app_b')),
  resource text NOT NULL CHECK (resource IN ('customer_a','customer_b','config_a','billing_a','billing_b','config_b')),
  action text NOT NULL CHECK (action IN ('read','update','delete')),
  payload jsonb,
  expires_at timestamptz NOT NULL,
  used boolean NOT NULL DEFAULT false,
  closed boolean NOT NULL DEFAULT false
);
CREATE INDEX capability_open_family ON business.capabilities(family) WHERE NOT closed;
GRANT SELECT,INSERT,UPDATE ON business.capabilities TO resource_controller;
GRANT SELECT ON business.receipts TO resource_controller;
GRANT SELECT,UPDATE ON business.capabilities TO resource_engine;
GRANT SELECT,UPDATE,DELETE ON business.records TO resource_engine;
GRANT INSERT ON business.receipts TO resource_engine;
CREATE POLICY resource_engine_records ON business.records TO resource_engine USING (true) WITH CHECK (true);
CREATE POLICY resource_engine_receipts ON business.receipts TO resource_engine WITH CHECK (true);
CREATE POLICY resource_controller_receipts ON business.receipts TO resource_controller USING (true);
ALTER TABLE business.records ADD CONSTRAINT encrypted_payload CHECK (
  jsonb_typeof(payload)='object' AND payload ? 'ciphertext' AND
  payload - 'ciphertext' = '{}'::jsonb AND
  jsonb_typeof(payload->'ciphertext')='string' AND
  payload->>'ciphertext' ~ '^vault:v[0-9]+:[A-Za-z0-9+/=]+$' AND
  octet_length(payload->>'ciphertext') <= 16384
);
CREATE FUNCTION business.perform(p_operation text, p_capability text, p_payload jsonb DEFAULT NULL)
RETURNS TABLE(http_status integer, resource text, action text, stored_payload jsonb)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  grant_row business.capabilities%ROWTYPE;
  effect jsonb;
  response_status integer;
BEGIN
  IF p_operation IS NULL OR p_operation !~ '^[a-f0-9]{32}$' OR
     p_capability IS NULL OR p_capability !~ '^[a-f0-9]{64}$' THEN
    RAISE EXCEPTION 'resource capability denied' USING ERRCODE='42501';
  END IF;
  SELECT * INTO grant_row FROM business.capabilities c
    WHERE c.operation=p_operation AND c.digest=encode(sha256(convert_to(p_capability,'UTF8')),'hex')
    FOR UPDATE;
  IF NOT FOUND OR grant_row.app_role<>session_user OR grant_row.used OR grant_row.closed OR
     grant_row.expires_at<=clock_timestamp() OR
     (session_user='app_a' AND grant_row.resource NOT IN ('customer_a','customer_b','config_a')) OR
     (session_user='app_b' AND grant_row.resource NOT IN ('billing_a','billing_b','config_b')) OR
     session_user NOT IN ('app_a','app_b') THEN
    RAISE EXCEPTION 'resource capability denied' USING ERRCODE='42501';
  END IF;
  IF p_payload IS DISTINCT FROM grant_row.payload OR
     (grant_row.action='update' AND p_payload IS NULL) OR
     (grant_row.action<>'update' AND p_payload IS NOT NULL) THEN
    RAISE EXCEPTION 'resource payload denied' USING ERRCODE='42501';
  END IF;
  UPDATE business.capabilities SET used=true WHERE operation=p_operation;
  IF grant_row.action='read' THEN
    SELECT r.payload INTO effect FROM business.records r WHERE r.resource=grant_row.resource FOR SHARE;
  ELSIF grant_row.action='update' THEN
    UPDATE business.records r SET payload=p_payload WHERE r.resource=grant_row.resource RETURNING r.payload INTO effect;
  ELSE
    DELETE FROM business.records r WHERE r.resource=grant_row.resource RETURNING r.payload INTO effect;
  END IF;
  response_status := CASE WHEN FOUND THEN 200 ELSE 404 END;
  INSERT INTO business.receipts(operation,resource,action,status,payload_digest)
    VALUES(p_operation,grant_row.resource,grant_row.action,response_status,
      CASE WHEN effect IS NULL THEN NULL ELSE encode(sha256(convert_to(effect->>'ciphertext','UTF8')),'hex') END);
  RETURN QUERY SELECT response_status,grant_row.resource,grant_row.action,
    CASE WHEN grant_row.action='delete' THEN NULL::jsonb ELSE effect END;
END;
$$;
ALTER FUNCTION business.perform(text,text,jsonb) OWNER TO resource_engine;
REVOKE ALL ON FUNCTION business.perform(text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION business.perform(text,text,jsonb) TO app_a,app_b;
