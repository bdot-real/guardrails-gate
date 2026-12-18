-- One answer per decision, and only where a person is asked. The app checks this too; this is the backstop.
ALTER TABLE signoff ADD CONSTRAINT signoff_once UNIQUE (decision_id);

CREATE FUNCTION signoff_needed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT FROM decision WHERE id = NEW.decision_id AND outcome IN ('team', 'human_review')) THEN
    RAISE EXCEPTION 'this decision does not take a sign-off';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER signoff_needed BEFORE INSERT ON signoff FOR EACH ROW EXECUTE FUNCTION signoff_needed();
