-- V11 一次入企可定向多个产品，按邀请时的顺序展示。此表不保存员工的当前权限。
CREATE TABLE iam_invitation_product (
    invitation_id uuid NOT NULL REFERENCES iam_tenant_invitation,
    product_id uuid NOT NULL REFERENCES iam_product,
    position integer NOT NULL CHECK (position > 0),
    PRIMARY KEY (invitation_id, product_id),
    UNIQUE (invitation_id, position)
);

INSERT INTO iam_invitation_product(invitation_id, product_id, position)
SELECT invitation_id, target_product_id, 1
FROM iam_tenant_invitation WHERE target_product_id IS NOT NULL;

ALTER TABLE iam_tenant_invitation DROP COLUMN target_product_id;
