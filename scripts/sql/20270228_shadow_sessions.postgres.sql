-- 父会话摘要只在受限账本中保存。审计事件引用独立 UUID。
CREATE TABLE audit.shadow_sessions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    parent_login text NOT NULL,
    actor_id text NOT NULL,
    actor_version bigint NOT NULL,
    jurisdiction_version bigint NOT NULL,
    tenant_id uuid NOT NULL,
    tenant_epoch bigint NOT NULL,
    subject_id text NOT NULL,
    subject_version bigint NOT NULL,
    issued_at bigint NOT NULL,
    expires_at bigint NOT NULL,
    ended_at bigint
);
CREATE UNIQUE INDEX shadow_parent_active ON audit.shadow_sessions(parent_login) WHERE ended_at IS NULL;

CREATE FUNCTION data.shadow_operator(member text,customer uuid,version bigint) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT data.emergency_operator(member,customer,version)
        AND NOT EXISTS (SELECT FROM data.principal_denied_apis WHERE user_id=member AND api_code='POST:/api/v1/platform/tenants/{id}/shadow')
        AND (EXISTS (SELECT FROM data.platform_administrators WHERE id=member)
            OR EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=member AND api_code='POST:/api/v1/platform/tenants/{id}/shadow'))
$$;

CREATE FUNCTION api.can_operate_customer(customer text,version bigint) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT EXISTS (SELECT FROM data.tenants t WHERE lower(t.code COLLATE "C")=lower(customer COLLATE "C")
        AND t.enabled AND NOT t.is_system AND data.emergency_operator(current_setting('adms.actor_id',true),t.id,version))
$$;

CREATE FUNCTION api.begin_shadow_login(parent text,customer text,epoch bigint,target text,reason text,deadline bigint,version bigint)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor data.iam_users%ROWTYPE; subject data.iam_users%ROWTYPE; realm data.tenants%ROWTYPE;
    ts bigint := (extract(epoch FROM clock_timestamp())*1000)::bigint; sid uuid;
BEGIN
    IF parent IS NULL OR parent !~ '^[A-Za-z0-9_-]{43}$' OR deadline IS NULL OR deadline<=ts
        OR reason IS NULL OR length(btrim(reason)) NOT BETWEEN 1 AND 256 OR reason ~ '[[:cntrl:]]'
        THEN RAISE invalid_parameter_value; END IF;
    SELECT * INTO actor FROM data.iam_users WHERE id=current_setting('adms.actor_id',true)
        AND (tenant_id=data.session_tenant() OR (bootstrap_admin AND data.session_tenant() IS NULL)) FOR SHARE;
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    SELECT * INTO realm FROM data.tenants WHERE lower(code COLLATE "C")=lower(customer COLLATE "C")
        AND enabled AND NOT is_system AND session_epoch=epoch FOR SHARE;
    IF NOT FOUND OR NOT data.shadow_operator(actor.id,realm.id,version) THEN RAISE insufficient_privilege; END IF;
    SELECT * INTO subject FROM data.iam_users WHERE tenant_id=realm.id AND username=target
        AND status AND NOT bootstrap_admin FOR SHARE;
    IF NOT FOUND THEN RAISE no_data_found; END IF;
    UPDATE audit.shadow_sessions SET ended_at=ts WHERE parent_login=parent AND ended_at IS NULL AND expires_at<=ts;
    INSERT INTO audit.shadow_sessions(parent_login,actor_id,actor_version,jurisdiction_version,tenant_id,tenant_epoch,
        subject_id,subject_version,issued_at,expires_at)
        VALUES(parent,actor.id,version,actor.jurisdiction_version,realm.id,epoch,subject.id,subject.authz_version,ts,deadline)
        RETURNING id INTO sid;
    PERFORM set_config('adms.tenant_id',realm.id::text,true);
    PERFORM set_config('adms.actor_id',subject.id,true);
    PERFORM set_config('adms.shadow_id',sid::text,true);
    PERFORM audit.append_command_audit('shadow.started','shadow',sid::text,jsonb_build_object('reason',btrim(reason)),ts);
    RETURN sid;
END $$;

-- 长连接按影子 ID 回查父登录，HTTP 请求还须验证浏览器持有相同的父 Cookie。
CREATE FUNCTION api.shadow_binding(sid uuid) RETURNS TABLE(parent_login text,actor_id text,actor_version bigint,
    subject_id text,subject_version bigint,tenant_id uuid,tenant_epoch bigint,issued_at bigint,expires_at bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT g.parent_login,g.actor_id,g.actor_version,g.subject_id,g.subject_version,g.tenant_id,g.tenant_epoch,g.issued_at,g.expires_at
    FROM audit.shadow_sessions g JOIN data.iam_users a ON a.id=g.actor_id AND a.jurisdiction_version=g.jurisdiction_version
    JOIN data.tenants t ON t.id=g.tenant_id AND t.enabled AND NOT t.is_system AND t.session_epoch=g.tenant_epoch
    JOIN data.iam_users u ON u.id=g.subject_id AND u.tenant_id=t.id AND u.status AND NOT u.bootstrap_admin
        AND u.authz_version=g.subject_version
    WHERE g.id=sid AND g.ended_at IS NULL AND g.expires_at>(extract(epoch FROM statement_timestamp())*1000)::bigint
        AND data.shadow_operator(a.id,t.id,g.actor_version)
$$;

-- 先由已有触发器留存有效主体，再把真实操作者及会话关联写入同一行。
CREATE FUNCTION api.bind_shadow_transaction(sid uuid,realm uuid,member text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    PERFORM FROM audit.shadow_sessions g JOIN data.tenants t ON t.id=g.tenant_id
        JOIN data.iam_users a ON a.id=g.actor_id JOIN data.iam_users u ON u.id=g.subject_id
        WHERE g.id=sid AND g.ended_at IS NULL AND g.tenant_id=realm AND g.subject_id=member
        FOR SHARE OF g,t,a,u;
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    IF NOT EXISTS (SELECT FROM api.shadow_binding(sid) WHERE tenant_id=realm AND subject_id=member) THEN RAISE insufficient_privilege; END IF;
    PERFORM set_config('adms.shadow_id',sid::text,true);
END $$;

CREATE FUNCTION audit.attribute_shadow_event() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE sid uuid := nullif(current_setting('adms.shadow_id',true),'')::uuid;
BEGIN
    IF sid IS NULL THEN RETURN NEW; END IF;
    SELECT s.subject_id,u.username,t.code,s.actor_id,a.username,a.tenant_id,p.code
        INTO STRICT NEW.subject_id,NEW.subject_login_name,NEW.subject_tenant_code,NEW.actor_id,NEW.actor_login_name,NEW.actor_tenant_id,NEW.actor_tenant_code
        FROM audit.shadow_sessions s JOIN data.iam_users u ON u.id=s.subject_id JOIN data.tenants t ON t.id=s.tenant_id
        JOIN data.iam_users a ON a.id=s.actor_id JOIN data.tenants p ON p.id=a.tenant_id
        WHERE s.id=sid AND s.tenant_id=NEW.tenant_id AND s.subject_id=current_setting('adms.actor_id',true);
    NEW.detail:=NEW.detail || jsonb_build_object('shadowId',sid);
    RETURN NEW;
END $$;
CREATE TRIGGER zz_shadow_actor BEFORE INSERT ON audit.audit_event FOR EACH ROW EXECUTE FUNCTION audit.attribute_shadow_event();

CREATE FUNCTION api.shadow_event(sid uuid,action text,summary text,detail jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE ts bigint := (extract(epoch FROM clock_timestamp())*1000)::bigint;
BEGIN
    IF sid IS DISTINCT FROM nullif(current_setting('adms.shadow_id',true),'')::uuid OR sid IS NULL
        OR NOT EXISTS (SELECT FROM api.shadow_binding(sid) WHERE tenant_id=data.session_tenant()
            AND subject_id=current_setting('adms.actor_id',true)) THEN RAISE insufficient_privilege; END IF;
    PERFORM audit.append_audit_event_v2(gen_random_uuid(),action,'shadow',sid::text,detail,ts,'INFO','backend',
        '影子登录',summary,NULL,NULL,NULL);
END $$;

CREATE FUNCTION api.end_shadow_login(sid uuid,parent text) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid; member text;
BEGIN
    UPDATE audit.shadow_sessions SET ended_at=(extract(epoch FROM clock_timestamp())*1000)::bigint
        WHERE id=sid AND parent_login=parent AND ended_at IS NULL RETURNING tenant_id,subject_id
        INTO realm,member;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM set_config('adms.tenant_id',realm::text,true),set_config('adms.actor_id',member,true),set_config('adms.shadow_id',sid::text,true);
    PERFORM audit.append_audit_event_v2(gen_random_uuid(),'shadow.ended','shadow',sid::text,'{}'::jsonb,
        (extract(epoch FROM clock_timestamp())*1000)::bigint,'INFO','backend','影子登录','结束影子登录',NULL,NULL,NULL);
    RETURN true;
END $$;

-- 多次 UPDATE 可能属于同一次保存。每次只留实际变化的属性名，不复制属性值。
CREATE FUNCTION audit.shadow_device_change() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE fields jsonb; sid uuid:=nullif(current_setting('adms.shadow_id',true),'')::uuid;
BEGIN
    SELECT jsonb_agg(k ORDER BY k) INTO fields FROM jsonb_object_keys(to_jsonb(NEW)) k
      WHERE k NOT IN ('updated_at','status_checked_at','last_seen_at') AND to_jsonb(OLD)->k IS DISTINCT FROM to_jsonb(NEW)->k;
    IF fields IS NOT NULL THEN
        PERFORM api.shadow_event(sid,'shadow.device.changed','修改了资产「'||left(NEW.name,128)||'」的属性',
            jsonb_build_object('deviceId',NEW.id,'changedFields',fields));
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER shadow_device_change AFTER UPDATE ON data.devices FOR EACH ROW
    WHEN (nullif(current_setting('adms.shadow_id',true),'') IS NOT NULL) EXECUTE FUNCTION audit.shadow_device_change();
