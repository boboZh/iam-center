ALTER TABLE iam_tenant_subscription
    ADD COLUMN roster_version iam_version NOT NULL DEFAULT 1;

CREATE TABLE iam_product_admin (
    tenant_id uuid NOT NULL,
    product_id uuid NOT NULL,
    membership_id uuid NOT NULL,
    account_id uuid NOT NULL,
    admin_version iam_version NOT NULL,
    granted_at timestamptz NOT NULL,
    granted_by uuid NOT NULL REFERENCES iam_account(account_id),
    revoked_at timestamptz,
    revoked_by uuid REFERENCES iam_account(account_id),
    PRIMARY KEY (tenant_id,product_id,membership_id),
    FOREIGN KEY (tenant_id,product_id)
        REFERENCES iam_tenant_subscription(tenant_id,product_id),
    FOREIGN KEY (membership_id,account_id,tenant_id)
        REFERENCES iam_account_tenant(id,account_id,tenant_id),
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)),
    CHECK (revoked_at IS NULL OR revoked_at >= granted_at)
);
CREATE INDEX product_admin_member
    ON iam_product_admin(membership_id,product_id) WHERE revoked_at IS NULL;
