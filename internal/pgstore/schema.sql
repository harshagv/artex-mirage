-- artex-mirage PostgreSQL replica, schema version 2.
--
-- Version 2 (P8a): findings have a target, emulator or artex-lab, and a lab
-- finding's fix is a patch against a pinned ARTEX commit. Neither needs a
-- table change: both are read from the verbatim records, so the views gain
-- columns at their ends and a version-1 database is upgraded by running
-- this file again. A record from before P8a has no target and reads as
-- emulator, as the store reads it.
--
-- The hash-chained JSONL files are the record. These tables are a queryable
-- replica of them, and the database is made to defend the same property the
-- files do: history is appended, never rewritten.
--
--   * every row keeps its record verbatim (json, not jsonb: jsonb rejects the
--     \u0000 an attacker can put in evidence, and reorders keys), so the chain
--     can be recomputed from the database alone;
--   * an insert must continue the chain: next seq, and prev_hash equal to the
--     previous row's hash;
--   * UPDATE, DELETE and TRUNCATE raise, even for the table owner.
--
-- A superuser can still disable triggers. That is why mirage-pg verify
-- recomputes every hash from the stored record and compares the head with the
-- file: the triggers stop accidents and a role without superuser; the check
-- catches everyone else.

CREATE TABLE IF NOT EXISTS mirage_schema (
    version    integer PRIMARY KEY,
    applied_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS evidence_records (
    seq         bigint PRIMARY KEY CHECK (seq > 0),
    prev_hash   text NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
    hash        text NOT NULL UNIQUE CHECK (hash ~ '^[0-9a-f]{64}$'),
    at          timestamptz NOT NULL,
    kind        text NOT NULL,
    service     text NOT NULL,
    session_id  text NOT NULL,
    remote_addr text NOT NULL,
    record      json NOT NULL,
    synced_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS evidence_records_session ON evidence_records (session_id, seq);
CREATE INDEX IF NOT EXISTS evidence_records_at ON evidence_records (at);

CREATE TABLE IF NOT EXISTS finding_records (
    seq         bigint PRIMARY KEY CHECK (seq > 0),
    prev_hash   text NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
    hash        text NOT NULL UNIQUE CHECK (hash ~ '^[0-9a-f]{64}$'),
    at          timestamptz NOT NULL,
    kind        text NOT NULL,
    finding_id  text NOT NULL,
    actor       text NOT NULL,
    agent_id    text NOT NULL,
    driver      text NOT NULL,
    from_status text NOT NULL,
    to_status   text NOT NULL,
    record      json NOT NULL,
    synced_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS finding_records_finding ON finding_records (finding_id, seq);

-- An insert must extend the chain by exactly one record.
CREATE OR REPLACE FUNCTION mirage_chain_extend() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    last_seq  bigint;
    last_hash text;
BEGIN
    EXECUTE format('SELECT seq, hash FROM %I ORDER BY seq DESC LIMIT 1', TG_TABLE_NAME)
        INTO last_seq, last_hash;
    IF last_seq IS NULL THEN
        last_seq  := 0;
        last_hash := '0000000000000000000000000000000000000000000000000000000000000000';
    END IF;
    IF NEW.seq <> last_seq + 1 THEN
        RAISE EXCEPTION 'mirage: % record % does not follow record %: the chain is appended to, one record at a time',
            TG_TABLE_NAME, NEW.seq, last_seq USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.prev_hash <> last_hash THEN
        RAISE EXCEPTION 'mirage: % record % chains to %, but record % hashes to %',
            TG_TABLE_NAME, NEW.seq, NEW.prev_hash, last_seq, last_hash USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END $$;

-- History is never rewritten.
CREATE OR REPLACE FUNCTION mirage_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'mirage: % is append-only; % refused', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'insufficient_privilege';
END $$;

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['evidence_records', 'finding_records'] LOOP
        EXECUTE format('DROP TRIGGER IF EXISTS chain_extend ON %I', t);
        EXECUTE format('CREATE TRIGGER chain_extend BEFORE INSERT ON %I FOR EACH ROW EXECUTE FUNCTION mirage_chain_extend()', t);
        EXECUTE format('DROP TRIGGER IF EXISTS append_only ON %I', t);
        EXECUTE format('CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION mirage_append_only()', t);
        EXECUTE format('DROP TRIGGER IF EXISTS append_only_truncate ON %I', t);
        EXECUTE format('CREATE TRIGGER append_only_truncate BEFORE TRUNCATE ON %I FOR EACH STATEMENT EXECUTE FUNCTION mirage_append_only()', t);
        EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON %I FROM PUBLIC', t);
    END LOOP;
END $$;

-- A finding's status is a fold over its records, as it is in the store:
-- there is no status column to disagree with the history.
CREATE OR REPLACE VIEW finding_status AS
SELECT o.finding_id,
       o.record -> 'entry' -> 'opened' ->> 'title'     AS title,
       o.record -> 'entry' -> 'opened' ->> 'severity'  AS severity,
       o.record -> 'entry' -> 'opened' ->> 'component' AS component,
       o.agent_id                                      AS submitted_by,
       o.at                                            AS opened_at,
       COALESCE(t.to_status, 'DISCOVERY')              AS status,
       COALESCE(t.at, o.at)                            AS updated_at,
       COALESCE(o.record -> 'entry' -> 'opened' ->> 'target', 'emulator') AS target
FROM finding_records o
LEFT JOIN LATERAL (
    SELECT to_status, at FROM finding_records t
    WHERE t.finding_id = o.finding_id AND t.kind = 'finding.transition'
    ORDER BY t.seq DESC LIMIT 1
) t ON true
WHERE o.kind = 'finding.opened';

-- Finding-to-commit traceability, as a query.
CREATE OR REPLACE VIEW finding_remediations AS
SELECT finding_id,
       seq,
       at,
       agent_id,
       record -> 'entry' -> 'remediation' ->> 'commit'     AS commit,
       record -> 'entry' -> 'remediation' -> 'files_changed' AS files_changed,
       record -> 'entry' -> 'remediation' ->> 'root_cause' AS root_cause,
       record -> 'entry' -> 'remediation' ->> 'approach'   AS approach,
       record -> 'entry' -> 'remediation' ->> 'artex_commit' AS artex_commit,
       record -> 'entry' -> 'remediation' ->> 'patch'        AS patch,
       record -> 'entry' -> 'remediation' ->> 'patch_sha256' AS patch_sha256
FROM finding_records
WHERE driver = 'REMEDIATION_SUBMITTED' AND kind = 'finding.transition';

INSERT INTO mirage_schema (version) VALUES (1), (2) ON CONFLICT DO NOTHING;
