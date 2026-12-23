-- 仅供隔离的认证测试库：保留期的边界、仍有效的会话和未到期的锁必须相互独立。
BEGIN;
CREATE ROLE auth_cleanup_fixture NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA identity, auth TO auth_cleanup_fixture;
GRANT EXECUTE ON FUNCTION identity.cleanup_expired(bigint, bigint) TO auth_cleanup_fixture;
INSERT INTO auth.auth_sessions
  (session_epoch, session_id, principal_id, authz_version_snapshot, created_at, last_seen_at, expires_at, absolute_expires_at)
VALUES (1, 'cleanup-old', 'fixture', 1, 1, 2, 890, 900),
       (1, 'cleanup-recent', 'fixture', 1, 1, 2, 901, 901),
       (1, 'cleanup-active', 'fixture', 1, 1, 2, 1500, 2000);
INSERT INTO auth.auth_request_nonce VALUES ('cleanup-old', 1000), ('cleanup-active', 1001);
INSERT INTO auth.auth_login_attempts VALUES
  (decode(repeat('01', 32), 'hex'), 'username', 4, 1, 900, 1000),
  (decode(repeat('02', 32), 'hex'), 'username', 4, 1, 900, 1001);
SET LOCAL ROLE auth_cleanup_fixture;
DO $$
DECLARE counts RECORD;
BEGIN
  ASSERT NOT has_table_privilege(current_user, 'auth.auth_sessions'::regclass, 'DELETE');
  SELECT * INTO STRICT counts FROM identity.cleanup_expired(1000, 100);
  ASSERT counts.deleted_sessions = 1 AND counts.deleted_nonces = 1 AND counts.deleted_attempts = 1;
  SELECT * INTO STRICT counts FROM identity.cleanup_expired(1000, 100);
  ASSERT counts.deleted_sessions = 0 AND counts.deleted_nonces = 0 AND counts.deleted_attempts = 0;
END;
$$;
RESET ROLE;
DO $$ BEGIN
  ASSERT (SELECT count(*) FROM auth.auth_sessions WHERE session_id IN ('cleanup-active', 'cleanup-recent')) = 2;
  ASSERT EXISTS (SELECT FROM auth.auth_login_attempts WHERE locked_until = 1001);
  ASSERT EXISTS (SELECT FROM auth.auth_request_nonce WHERE nonce = 'cleanup-active');
END; $$;
ROLLBACK;
