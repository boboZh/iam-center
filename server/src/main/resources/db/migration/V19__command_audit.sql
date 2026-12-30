ALTER TABLE iam_audit_log
    ADD COLUMN before_state jsonb,
    ADD COLUMN after_state jsonb,
    ADD COLUMN affected_summary jsonb;

CREATE TABLE iam_command_result (
    principal text NOT NULL,
    operation text NOT NULL,
    request_key uuid NOT NULL,
    body_digest text NOT NULL,
    resource_id uuid NOT NULL,
    revision iam_version NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (principal, operation, request_key)
);
CREATE INDEX command_age ON iam_command_result(created_at);
