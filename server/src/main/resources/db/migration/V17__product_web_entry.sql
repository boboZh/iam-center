ALTER TABLE iam_product
    ADD COLUMN default_web_client_id varchar(100) REFERENCES oauth2_registered_client(client_id),
    ADD COLUMN entry_url text,
    ADD CONSTRAINT product_web_entry_pair CHECK ((default_web_client_id IS NULL) = (entry_url IS NULL));
