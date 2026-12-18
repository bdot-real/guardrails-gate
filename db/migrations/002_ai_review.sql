-- What the AI reviewer said, kept whole so a person can read it and a decision can be explained.
CREATE TABLE review (
  version_id uuid PRIMARY KEY REFERENCES version,
  summary text NOT NULL,
  confidence text NOT NULL CHECK (confidence IN ('low', 'medium', 'high')),
  observations jsonb NOT NULL,
  sent jsonb NOT NULL, -- path and hash of every file that left the building
  model_version text NOT NULL,
  prompt_version text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT, INSERT ON review TO gate_app;
