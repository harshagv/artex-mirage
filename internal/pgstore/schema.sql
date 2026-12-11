-- artex-mirage PostgreSQL replica, schema version 4.
--
-- Version 4 (P9d): a lab finding may also be fixed by removing a patch the
-- lab manifest introduced (Demo 3). The record says which, in
-- removes_patch; finding_remediations gains it as its last column. A
-- version-3 database is upgraded by running this file again.
--
-- Version 3 (P8d): scenario run logs. Each run log is its own chain, so the
-- table holds many chains, keyed by run: (run_id, seq). The same defences
-- apply per run -- verbatim records, an insert must extend its run's chain,
-- no UPDATE, DELETE or TRUNCATE -- and two views put runs, and the evidence
-- each one cites, beside the evidence they cite. A version-2 database is
-- upgraded by running this file again; nothing in the older tables changes.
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

-- Scenario run logs (P8d). One chain per run_id.
CREATE TABLE IF NOT EXISTS scenario_run_records (
    run_id      text NOT NULL CHECK (run_id <> ''),
    seq         bigint NOT NULL CHECK (seq > 0),
    prev_hash   text NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
    hash        text NOT NULL UNIQUE CHECK (hash ~ '^[0-9a-f]{64}$'),
    at          timestamptz NOT NULL,
    kind        text NOT NULL,
    scenario_id text NOT NULL,
    step        text NOT NULL,
    section     text NOT NULL,
    record      json NOT NULL,
    synced_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (run_id, seq)
);
CREATE INDEX IF NOT EXISTS scenario_run_records_scenario ON scenario_run_records (scenario_id, run_id);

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

-- An insert must extend its own run's chain by exactly one record, and a
-- run starts with run.start, as its log does.
CREATE OR REPLACE FUNCTION mirage_run_chain_extend() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    last_seq  bigint;
    last_hash text;
BEGIN
    SELECT seq, hash INTO last_seq, last_hash FROM scenario_run_records
        WHERE run_id = NEW.run_id ORDER BY seq DESC LIMIT 1;
    IF last_seq IS NULL THEN
        last_seq  := 0;
        last_hash := '0000000000000000000000000000000000000000000000000000000000000000';
    END IF;
    IF NEW.seq <> last_seq + 1 THEN
        RAISE EXCEPTION 'mirage: run % record % does not follow record %: a run''s chain is appended to, one record at a time',
            NEW.run_id, NEW.seq, last_seq USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.prev_hash <> last_hash THEN
        RAISE EXCEPTION 'mirage: run % record % chains to %, but record % hashes to %',
            NEW.run_id, NEW.seq, NEW.prev_hash, last_seq, last_hash USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.seq = 1 AND NEW.kind <> 'run.start' THEN
        RAISE EXCEPTION 'mirage: run % starts with %, not run.start', NEW.run_id, NEW.kind
            USING ERRCODE = 'integrity_constraint_violation';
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
    DROP TRIGGER IF EXISTS chain_extend ON scenario_run_records;
    CREATE TRIGGER chain_extend BEFORE INSERT ON scenario_run_records FOR EACH ROW EXECUTE FUNCTION mirage_run_chain_extend();
    DROP TRIGGER IF EXISTS append_only ON scenario_run_records;
    CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON scenario_run_records FOR EACH ROW EXECUTE FUNCTION mirage_append_only();
    DROP TRIGGER IF EXISTS append_only_truncate ON scenario_run_records;
    CREATE TRIGGER append_only_truncate BEFORE TRUNCATE ON scenario_run_records FOR EACH STATEMENT EXECUTE FUNCTION mirage_append_only();
    REVOKE UPDATE, DELETE, TRUNCATE ON scenario_run_records FROM PUBLIC;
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
       record -> 'entry' -> 'remediation' ->> 'patch_sha256' AS patch_sha256,
       record -> 'entry' -> 'remediation' ->> 'removes_patch' AS removes_patch
FROM finding_records
WHERE driver = 'REMEDIATION_SUBMITTED' AND kind = 'finding.transition';

-- One row per run. Its verdict and criteria are read from its verdict
-- record; a run without a verdict and a run.end did not finish.
CREATE OR REPLACE VIEW scenario_runs AS
SELECT s.run_id,
       s.scenario_id,
       s.record -> 'entry' ->> 'scenario_sha256'        AS scenario_sha256,
       s.record -> 'entry' ->> 'replay_of'              AS replay_of,
       s.at                                             AS started_at,
       l.at                                             AS last_at,
       l.seq                                            AS records,
       l.hash                                           AS head,
       (v.seq IS NOT NULL AND e.seq IS NOT NULL)        AS finished,
       COALESCE((v.record -> 'entry' ->> 'passed')::boolean, false) AS passed,
       v.record -> 'entry' -> 'criteria'                AS criteria
FROM scenario_run_records s
LEFT JOIN LATERAL (
    SELECT seq, hash, at FROM scenario_run_records x
    WHERE x.run_id = s.run_id ORDER BY seq DESC LIMIT 1
) l ON true
LEFT JOIN LATERAL (
    SELECT seq, record FROM scenario_run_records x
    WHERE x.run_id = s.run_id AND x.kind = 'verdict' ORDER BY seq DESC LIMIT 1
) v ON true
LEFT JOIN LATERAL (
    SELECT seq FROM scenario_run_records x
    WHERE x.run_id = s.run_id AND x.kind = 'run.end' LIMIT 1
) e ON true
WHERE s.seq = 1;

-- Each evidence record a run cites, one row per citation, beside the
-- evidence log's own record. cited_session is that record's session;
-- head_matches says whether the evidence head the run recorded is this
-- replica's record at that position. A NULL cited_session or a false
-- head_matches means the run read a different evidence log, or this replica
-- is behind it.
CREATE OR REPLACE VIEW scenario_run_citations AS
SELECT r.run_id,
       r.scenario_id,
       r.seq                                                AS run_seq,
       r.section,
       (r.record -> 'entry' ->> 'index')::int               AS requirement,
       COALESCE((r.record -> 'entry' ->> 'held')::boolean, false) AS held,
       c.value::bigint                                      AS evidence_seq,
       ev.session_id                                        AS cited_session,
       (r.record -> 'entry' ->> 'evidence_head_seq')::bigint AS evidence_head_seq,
       r.record -> 'entry' ->> 'evidence_head'              AS evidence_head,
       (h.hash IS NOT DISTINCT FROM r.record -> 'entry' ->> 'evidence_head') AS head_matches
FROM scenario_run_records r
CROSS JOIN LATERAL json_array_elements_text(COALESCE(r.record -> 'entry' -> 'evidence_seqs', '[]'::json)) c
LEFT JOIN evidence_records ev ON ev.seq = c.value::bigint
LEFT JOIN evidence_records h ON h.seq = (r.record -> 'entry' ->> 'evidence_head_seq')::bigint
WHERE r.kind = 'evidence';

INSERT INTO mirage_schema (version) VALUES (1), (2), (3), (4) ON CONFLICT DO NOTHING;
