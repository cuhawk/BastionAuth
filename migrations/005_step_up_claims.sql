SET lock_timeout = '2s';
SET statement_timeout = '30s';

ALTER TABLE access_tokens ADD COLUMN acr text, ADD COLUMN auth_time bigint;
