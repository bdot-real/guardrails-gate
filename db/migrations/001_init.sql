-- Run as the owner. The application connects as a member of gate_app, which owns nothing.
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'gate_app') THEN CREATE ROLE gate_app NOLOGIN; END IF;
END $$;

CREATE TABLE submission (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  submitter text NOT NULL,
  purpose text NOT NULL,
  users integer NOT NULL CHECK (users >= 1),
  declared_data_class text NOT NULL CHECK (declared_data_class IN ('none', 'internal', 'client')),
  systems text[] NOT NULL DEFAULT '{}',
  writes_core_system boolean NOT NULL,
  client_facing_output boolean NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE version (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  submission_id uuid NOT NULL REFERENCES submission,
  content_hash text NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (submission_id, content_hash)
);

CREATE TABLE job (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  version_id uuid NOT NULL REFERENCES version,
  kind text NOT NULL,
  state text NOT NULL DEFAULT 'ready' CHECK (state IN ('ready', 'running', 'done', 'failed')),
  attempts integer NOT NULL DEFAULT 0,
  locked_until timestamptz, -- running: when the worker is presumed dead. ready: not before this time
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (version_id, kind)
);
CREATE INDEX job_open ON job (created_at) WHERE state IN ('ready', 'running');

-- One row per tool per version. A missing row means that tool never reported.
CREATE TABLE evidence (
  version_id uuid NOT NULL REFERENCES version,
  tool text NOT NULL,
  status text NOT NULL CHECK (status IN ('complete', 'incomplete')),
  reason text,
  data_updated_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (version_id, tool)
);

CREATE TABLE finding (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  version_id uuid NOT NULL REFERENCES version,
  source text NOT NULL CHECK (source IN ('scanner', 'ai')),
  tool text NOT NULL,
  kind text NOT NULL,
  severity text NOT NULL,
  confidence text,
  file text NOT NULL,
  line integer,
  summary text NOT NULL
);

CREATE TABLE decision (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  version_id uuid NOT NULL REFERENCES version,
  outcome text NOT NULL CHECK (outcome IN ('blocked', 'human_review', 'engineering', 'team', 'personal')),
  matched_rules text[] NOT NULL,
  reasons jsonb NOT NULL,
  input jsonb NOT NULL, -- the exact policy input, so the decision can be replayed (ADR 0003)
  policy_version text NOT NULL,
  model_version text,
  prompt_version text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE signoff (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  decision_id uuid NOT NULL REFERENCES decision,
  reviewer text NOT NULL,
  verdict text NOT NULL CHECK (verdict IN ('approved', 'rejected')),
  reason text NOT NULL CHECK (reason <> ''),
  created_at timestamptz NOT NULL DEFAULT now()
);

-- Threat model: a reviewer cannot approve their own tool.
CREATE FUNCTION signoff_not_own() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (
    SELECT FROM decision d JOIN version v ON v.id = d.version_id JOIN submission s ON s.id = v.submission_id
    WHERE d.id = NEW.decision_id AND lower(s.submitter) = lower(NEW.reviewer)
  ) THEN RAISE EXCEPTION 'a reviewer cannot sign off their own submission'; END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER signoff_not_own BEFORE INSERT ON signoff FOR EACH ROW EXECUTE FUNCTION signoff_not_own();

CREATE TABLE audit_event (
  seq bigint PRIMARY KEY CHECK (seq >= 1),
  at text NOT NULL, -- ISO 8601 text, because the exact characters are hashed
  actor text NOT NULL,
  action text NOT NULL,
  subject text NOT NULL,
  payload_hash text NOT NULL,
  prev_hash text NOT NULL UNIQUE, -- the chain cannot fork
  hash text NOT NULL UNIQUE
);

-- Evidence, decisions and audit events are written once. Only jobs change.
GRANT SELECT, INSERT ON submission, version, evidence, finding, decision, signoff, audit_event TO gate_app;
GRANT SELECT, INSERT, UPDATE ON job TO gate_app;
