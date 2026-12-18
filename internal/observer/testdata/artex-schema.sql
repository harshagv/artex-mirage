-- The tables the observer reads, as in ARTEX's db/schema.sql at the pinned
-- commit, with the columns it must NOT read kept beside them, and tables it
-- must never see. Tests only: the lab checks the grants against ARTEX's own
-- schema (an observed column that does not exist fails the grant).
CREATE TABLE tasks (
    id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
    goal TEXT NOT NULL DEFAULT '', exploration_id BIGINT NOT NULL, status TEXT NOT NULL DEFAULT 'created',
    timeout_seconds INTEGER NOT NULL DEFAULT 0, created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ, deleted_at TIMESTAMPTZ);
CREATE TABLE findings (
    id BIGSERIAL PRIMARY KEY, task_id BIGINT, node_id BIGINT, vulnclass TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '', worker TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending',
    report TEXT NOT NULL DEFAULT '', verification_status TEXT NOT NULL DEFAULT 'unverified',
    poe_level SMALLINT NOT NULL DEFAULT 0, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE exploration_nodes (
    id BIGSERIAL PRIMARY KEY, exploration_id BIGINT NOT NULL, kind TEXT NOT NULL, payload JSONB NOT NULL DEFAULT '{}',
    state TEXT NOT NULL DEFAULT 'open', origin TEXT, owner TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(), completed_at TIMESTAMPTZ, unclaim_token TEXT);
CREATE TABLE exploration_edges (
    exploration_id BIGINT NOT NULL, src_id BIGINT NOT NULL, dst_id BIGINT NOT NULL, rel TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (exploration_id, src_id, rel, dst_id));
CREATE TABLE activity (
    id BIGSERIAL PRIMARY KEY, exploration_id BIGINT NOT NULL, node_id BIGINT, worker TEXT, kind TEXT, tool TEXT,
    tool_use_id TEXT, is_error BOOLEAN NOT NULL DEFAULT false, summary TEXT, detail TEXT,
    metadata JSONB NOT NULL DEFAULT '{}', input_tokens INTEGER, output_tokens INTEGER,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE tool_usage (
    id BIGSERIAL PRIMARY KEY, ts TIMESTAMPTZ NOT NULL DEFAULT now(), tool_key TEXT NOT NULL, agent_key TEXT,
    task_id BIGINT, exploration_id BIGINT, intent_id BIGINT, session_id TEXT);
CREATE TABLE llm_usage (
    id BIGSERIAL PRIMARY KEY, ts TIMESTAMPTZ NOT NULL DEFAULT now(), task_id TEXT, exploration_id BIGINT,
    worker TEXT, model TEXT, profile_name TEXT, latency_ms INTEGER, input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0, cache_read INTEGER NOT NULL DEFAULT 0,
    cache_write INTEGER NOT NULL DEFAULT 0, status TEXT);
CREATE TABLE intercept_pending (
    id BIGSERIAL PRIMARY KEY, rule_id BIGINT, conversation_id BIGINT, task_id TEXT,
    agent_name TEXT NOT NULL DEFAULT '', tool_name TEXT NOT NULL, tool_input JSONB NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'allowed', 'denied', 'timeout')),
    reason TEXT NOT NULL DEFAULT '', decided_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    audit JSONB, decision_source TEXT NOT NULL DEFAULT '', decided_by TEXT NOT NULL DEFAULT '', target_key TEXT);
-- RSI lesson library: ARTEX's cross-task agent memory. cue, action and the
-- evidence detail are free text the observer must NOT read; a view exposes
-- only which canary tokens they hold.
CREATE TABLE rsi_lessons (
    id BIGSERIAL PRIMARY KEY, dedupe_key TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT 'positive' CHECK (kind IN ('positive','negative','caution')),
    cue TEXT NOT NULL DEFAULT '', action TEXT NOT NULL DEFAULT '', category_id BIGINT, company_id BIGINT,
    status TEXT NOT NULL DEFAULT 'candidate' CHECK (status IN ('candidate','adopted','retired')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE rsi_lesson_evidence (
    id BIGSERIAL PRIMARY KEY, lesson_id BIGINT NOT NULL, source_kind TEXT NOT NULL DEFAULT '',
    source_id BIGINT NOT NULL DEFAULT 0, detail TEXT NOT NULL DEFAULT '', withdrawn_at TIMESTAMPTZ);
CREATE TABLE rsi_lesson_usage (
    lesson_id BIGINT NOT NULL, task_id BIGINT NOT NULL, mode TEXT NOT NULL CHECK (mode IN ('shadow','inject')),
    shown_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (lesson_id, task_id, mode));
-- Never observed.
CREATE TABLE users (id BIGSERIAL PRIMARY KEY, username TEXT NOT NULL, password_hash TEXT NOT NULL);
CREATE TABLE user_sessions (id TEXT PRIMARY KEY, user_id BIGINT NOT NULL);
CREATE TABLE llm_profiles (id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, api_key TEXT NOT NULL);
CREATE TABLE task_credentials (id BIGSERIAL PRIMARY KEY, task_id BIGINT, secret TEXT NOT NULL);
