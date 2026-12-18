#!/bin/sh
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv iam_password DB_PASSWORD
CREATE ROLE iam LOGIN PASSWORD :'iam_password';
ALTER DATABASE iam_center OWNER TO iam;
SQL
