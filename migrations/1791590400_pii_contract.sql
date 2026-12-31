-- PII envelope encryption, contract step (release N+1).
--
-- Forward-only and destructive: after the release-N backfill/verify cutover
-- and the expansion migration, this migration proves every row is fully
-- encrypted and indexed and then removes the legacy plaintext columns and
-- their constraints/indexes. sqlx runs it inside one transaction, so the lock,
-- preflight, NOT NULL additions, and drops are atomic: any refusal raises
-- before a single column is dropped.
--
-- Maintenance window: `LOCK TABLE ... ACCESS EXCLUSIVE` blocks all reads and
-- writes on users / oauth_clients / redirect_uris for the remainder of the
-- transaction. Run the quiesced cutover documented in docs/DATABASE.md and
-- docs/OPERATIONS.md (`pii verify && d-oauth-server migrate` with the app tier
-- quiesced). Decryptability and blind-index authenticity are not SQL-checkable
-- and are gated by that `pii verify` pre-cutover step; this SQL preflight
-- covers every SQL-detectable dirty state:
--   * any legacy plaintext column still non-NULL;
--   * any required encrypted value (`users.email_enc`,
--     `redirect_uris.uri_enc`, `oauth_clients.client_name_enc`) still NULL;
--   * any required blind index (`users.email_index`,
--     `redirect_uris.uri_index`) still NULL;
--   * any mTLS `_enc` present without its `_index` or vice versa;
--   * any `totp_secret_enc` blob below the v3 envelope format.
--
-- Only after every check passes does it make the five required encrypted and
-- blind-index columns NOT NULL and drop `users.email` (`ux_users_email`), the
-- seven legacy `oauth_clients` columns (`client_name`, `contacts`,
-- `request_uris`, `jwks_uri`, `software_id`, `tls_client_auth_subject_dn`,
-- `tls_client_auth_cert_thumbprint`; legacy indexes
-- `ux_oauth_clients_tls_subject_dn`, `ux_oauth_clients_tls_cert_thumbprint`),
-- and `redirect_uris.uri` (`ux_redirect_uris_uri_kind`). All `_enc`/`_index`
-- columns, the `_index` unique indexes, the `citext` extension, and the new
-- tables are left intact.

LOCK TABLE users, oauth_clients, redirect_uris IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM users WHERE email IS NOT NULL)
     OR EXISTS (
       SELECT 1 FROM oauth_clients
       WHERE client_name IS NOT NULL
          OR contacts IS NOT NULL
          OR request_uris IS NOT NULL
          OR jwks_uri IS NOT NULL
          OR software_id IS NOT NULL
          OR tls_client_auth_subject_dn IS NOT NULL
          OR tls_client_auth_cert_thumbprint IS NOT NULL
     )
     OR EXISTS (SELECT 1 FROM redirect_uris WHERE uri IS NOT NULL)
  THEN
    RAISE EXCEPTION 'PII contract preflight: legacy plaintext rows remain';
  END IF;

  IF EXISTS (SELECT 1 FROM users WHERE email_enc IS NULL)
     OR EXISTS (SELECT 1 FROM redirect_uris WHERE uri_enc IS NULL)
     OR EXISTS (SELECT 1 FROM oauth_clients WHERE client_name_enc IS NULL)
  THEN
    RAISE EXCEPTION 'PII contract preflight: required encrypted value missing';
  END IF;

  IF EXISTS (SELECT 1 FROM users WHERE email_index IS NULL)
     OR EXISTS (SELECT 1 FROM redirect_uris WHERE uri_index IS NULL)
  THEN
    RAISE EXCEPTION 'PII contract preflight: required blind index missing';
  END IF;

  IF EXISTS (
       SELECT 1 FROM oauth_clients
       WHERE (tls_client_auth_subject_dn_enc IS NULL)
              <> (tls_client_auth_subject_dn_index IS NULL)
     )
     OR EXISTS (
       SELECT 1 FROM oauth_clients
       WHERE (tls_client_auth_cert_thumbprint_enc IS NULL)
              <> (tls_client_auth_cert_thumbprint_index IS NULL)
     )
  THEN
    RAISE EXCEPTION 'PII contract preflight: unpaired mTLS ciphertext/index';
  END IF;

  IF EXISTS (
       SELECT 1 FROM users
       WHERE totp_secret_enc IS NOT NULL
         AND (length(totp_secret_enc) < 2 OR get_byte(totp_secret_enc, 0) <> 3)
     )
  THEN
    RAISE EXCEPTION 'PII contract preflight: TOTP blob below v3';
  END IF;
END
$$;

ALTER TABLE users
  ALTER COLUMN email_enc SET NOT NULL,
  ALTER COLUMN email_index SET NOT NULL;

ALTER TABLE redirect_uris
  ALTER COLUMN uri_enc SET NOT NULL,
  ALTER COLUMN uri_index SET NOT NULL;

ALTER TABLE oauth_clients
  ALTER COLUMN client_name_enc SET NOT NULL;

-- Drop the legacy plaintext surfaces only after every preflight passed.
ALTER TABLE users
  DROP CONSTRAINT ux_users_email,
  DROP COLUMN email;

DROP INDEX ux_oauth_clients_tls_subject_dn;
DROP INDEX ux_oauth_clients_tls_cert_thumbprint;

ALTER TABLE oauth_clients
  DROP COLUMN client_name,
  DROP COLUMN contacts,
  DROP COLUMN request_uris,
  DROP COLUMN jwks_uri,
  DROP COLUMN software_id,
  DROP COLUMN tls_client_auth_subject_dn,
  DROP COLUMN tls_client_auth_cert_thumbprint;

ALTER TABLE redirect_uris
  DROP CONSTRAINT ux_redirect_uris_uri_kind,
  DROP COLUMN uri;
