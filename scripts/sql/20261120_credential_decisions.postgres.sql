-- 主库只保存 IAM 事务已提交的事实；密码及哈希始终留在认证执行面。
CREATE TABLE IF NOT EXISTS data.credential_change_decisions (
    operation_id UUID PRIMARY KEY
);

CREATE OR REPLACE FUNCTION api.record_credential_decision(p_operation UUID) RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, data, audit AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('iam:credential-decision:' || p_operation::text, 0));
    INSERT INTO data.credential_change_decisions(operation_id) VALUES (p_operation);
END;
$$;

-- 未决返回 NULL；调用方必须保持事务至执行面确认结果并清理决议。
CREATE OR REPLACE FUNCTION api.read_credential_decision(p_operation UUID) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, data, audit AS $$
BEGIN
    IF NOT pg_try_advisory_xact_lock(hashtextextended('iam:credential-decision:' || p_operation::text, 0)) THEN
        RETURN NULL;
    END IF;
    RETURN EXISTS(SELECT 1 FROM data.credential_change_decisions WHERE operation_id = p_operation);
END;
$$;

CREATE OR REPLACE FUNCTION api.ack_credential_decision(p_operation UUID) RETURNS VOID
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, data, audit AS $$
    DELETE FROM data.credential_change_decisions WHERE operation_id = p_operation;
$$;
