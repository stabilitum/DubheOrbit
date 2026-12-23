-- 交接执行者只可核对来源设备是否还有在途工单。
CREATE POLICY capability_cross_transfer_check ON data.asset_capabilities FOR SELECT TO CURRENT_USER
    USING (tenant_id=data.session_tenant() AND kind='work_order' AND EXISTS (SELECT FROM data.platform_administrators
        WHERE id=current_setting('adms.actor_id',true)));

-- 监督入口仅向本租户的系统审计角色开放。列表和终止各自校验实际 API 授权。
CREATE FUNCTION data.can_supervise_session(endpoint text) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
    SELECT EXISTS (SELECT FROM data.principal_role_features f
        JOIN data.iam_roles r ON (r.tenant_id,r.id)=(f.tenant_id,f.role_id)
        JOIN data.principal_effective_apis a ON a.user_id=f.user_id
        WHERE f.tenant_id=data.session_tenant() AND f.user_id=current_setting('adms.actor_id',true)
          AND r.tenant_role_key='tenant.auditor' AND f.feature_key='tenant.session.supervise'
          AND a.api_code=endpoint)
$$;

CREATE FUNCTION api.supervised_sessions(after_id text, batch_size integer) RETURNS SETOF jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    IF NOT data.can_supervise_session('GET:/api/v1/remote/supervised-sessions') THEN RAISE insufficient_privilege; END IF;
    IF batch_size IS NULL OR batch_size NOT BETWEEN 1 AND 100 OR length(after_id)>128 THEN RAISE invalid_parameter_value; END IF;
    RETURN QUERY SELECT jsonb_build_object('id',s.session_id,'userId',s.user_id,'deviceId',s.device_id,
          'protocol',s.protocol,'state',s.state,'createdAt',s.created_at)
        FROM data.remote_sessions s WHERE s.tenant_id=data.session_tenant()
          AND s.state IN ('CREATED','CONNECTING','ACTIVE')
          AND s.expires_at>extract(epoch FROM statement_timestamp())*1000
          AND (after_id IS NULL OR s.session_id>after_id)
        ORDER BY s.session_id LIMIT batch_size;
END $$;

CREATE FUNCTION api.terminate_supervised_session(target text, reason text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE session_row data.remote_sessions%ROWTYPE;
    ts bigint:=(extract(epoch FROM clock_timestamp())*1000)::bigint;
BEGIN
    IF NOT data.can_supervise_session('POST:/api/v1/remote/supervised-sessions/{id}/terminate')
        THEN RAISE insufficient_privilege; END IF;
    IF reason IS NULL OR length(btrim(reason)) NOT BETWEEN 1 AND 200 OR reason ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
    UPDATE data.remote_sessions SET state='CLOSED',closed_at=ts,close_reason='审计员终止会话'
        WHERE tenant_id=data.session_tenant() AND session_id=target AND state IN ('CREATED','CONNECTING','ACTIVE')
          AND expires_at>ts RETURNING * INTO session_row;
    IF NOT FOUND THEN RAISE no_data_found; END IF;
    PERFORM audit.append_command_audit('remote.session.terminated','remote_session',target,
        jsonb_build_object('reason',btrim(reason),'userId',session_row.user_id,'deviceId',session_row.device_id),ts);
END $$;
REVOKE ALL ON FUNCTION data.can_supervise_session(text),api.supervised_sessions(text,integer),
    api.terminate_supervised_session(text,text) FROM PUBLIC;
