-- 公告代办只开放三个固定动作；行级策略与本人读取共用，改写身份只在此函数调用内有效。
CREATE FUNCTION api.notice_page(integer,bigint,boolean) RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
WITH inbox AS NOT MATERIALIZED (
            SELECT n.id,n.title,n.published_at AS "publishedAt",r.read_at AS "readAt"
            FROM data.tenant_notices n LEFT JOIN data.tenant_notice_receipts r
              ON (r.tenant_id,r.notice_id)=(n.tenant_id,n.id) AND r.user_id=current_setting('adms.actor_id',true)
            WHERE NOT $3 OR r.read_at IS NULL)
         SELECT jsonb_build_object('total',(SELECT count(*) FROM inbox),
            'list',COALESCE((SELECT jsonb_agg(to_jsonb(i) ORDER BY i."publishedAt" DESC,i.id DESC)
              FROM (SELECT * FROM inbox ORDER BY "publishedAt" DESC,id DESC LIMIT $1 OFFSET $2) i),'[]'::jsonb))
$$;
CREATE FUNCTION api.notice_detail(uuid) RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
SELECT jsonb_build_object('title',title,'body',body,'publishedAt',n.published_at,'readAt',r.read_at)
         FROM data.tenant_notices n LEFT JOIN data.tenant_notice_receipts r
         ON (r.tenant_id,r.notice_id)=(n.tenant_id,n.id) AND r.user_id=current_setting('adms.actor_id',true) WHERE n.id=$1
$$;
REVOKE ALL ON FUNCTION api.notice_page(integer,bigint,boolean), api.notice_detail(uuid) FROM PUBLIC;

ALTER TABLE audit.audit_event ADD COLUMN subject_id text, ADD COLUMN subject_login_name text, ADD COLUMN subject_tenant_code text, ADD COLUMN business_consent_id uuid;
-- 只有受保护的业务函数能够填充这组字段；不解析客户端提交的 JSON 作为身份。
CREATE FUNCTION data.write_notice_receipt(p_notice uuid,g data.business_consents) RETURNS boolean LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); actor text:=current_setting('adms.actor_id',true); event uuid;
BEGIN
    IF NOT EXISTS (SELECT FROM data.tenant_notices n WHERE n.id=p_notice AND n.tenant_id=realm)
      OR NOT EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=actor AND api_code='POST:/api/v1/notices/{id}/read') THEN RETURN false; END IF;
    INSERT INTO data.tenant_notice_receipts(tenant_id,user_id,notice_id) VALUES(realm,actor,p_notice) ON CONFLICT DO NOTHING;
    IF FOUND THEN
        event:=audit.append_command_audit('notice.read','tenant_notice',p_notice::text,'{}'::jsonb,(extract(epoch FROM clock_timestamp())*1000)::bigint);
        IF g.id IS NOT NULL THEN
            UPDATE audit.audit_event e SET subject_id=e.actor_id,subject_login_name=e.actor_login_name,subject_tenant_code=e.actor_tenant_code,
              actor_id=g.operator_id,actor_tenant_id=g.operator_tenant,actor_login_name=o.username,actor_tenant_code=t.code,business_consent_id=g.id
              FROM data.iam_users o JOIN data.tenants t ON t.id=o.tenant_id WHERE e.event_id=event AND o.id=g.operator_id AND t.id=g.operator_tenant;
            IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
        END IF;
    END IF;
    RETURN true;
END $$;
REVOKE ALL ON FUNCTION data.write_notice_receipt(uuid,data.business_consents) FROM PUBLIC;
CREATE OR REPLACE FUNCTION api.mark_notice_read(p_notice uuid) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT data.write_notice_receipt(p_notice,NULL)
$$;

CREATE FUNCTION api.consented_notice(p_id uuid,p_parent text,p_action text,p_notice uuid,p_limit integer,p_offset bigint,p_unread boolean) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE g data.business_consents; old_realm text:=current_setting('adms.tenant_id',true); action_code text; result jsonb;
BEGIN
    g:=data.lock_accepted_business_consent(p_id,p_parent);
    IF g.id IS NULL THEN RAISE insufficient_privilege; END IF;
    action_code:=CASE p_action WHEN 'list' THEN 'GET:/api/v1/notices' WHEN 'detail' THEN 'GET:/api/v1/notices/{id}' WHEN 'receipt' THEN 'POST:/api/v1/notices/{id}/read' END;
    IF action_code IS NULL OR (p_action='list')<>(p_notice IS NULL) OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000000 OR p_unread IS NULL THEN RAISE invalid_parameter_value; END IF;
    PERFORM set_config('adms.tenant_id',g.subject_tenant::text,true),set_config('adms.actor_id',g.subject_id,true);
    IF NOT row_security_active('data.tenant_notices') OR NOT row_security_active('data.tenant_notice_receipts') OR NOT EXISTS(SELECT FROM data.principal_effective_apis WHERE user_id=g.subject_id AND api_code=action_code) THEN RAISE insufficient_privilege; END IF;
    CASE p_action WHEN 'list' THEN result:=api.notice_page(p_limit,p_offset,p_unread);
        WHEN 'detail' THEN result:=api.notice_detail(p_notice);
        WHEN 'receipt' THEN IF data.write_notice_receipt(p_notice,g) THEN result:='{"read":true}'::jsonb; END IF;
    END CASE;
    PERFORM set_config('adms.tenant_id',coalesce(old_realm,''),true),set_config('adms.actor_id',g.operator_id,true);
    RETURN result;
END $$;
REVOKE ALL ON FUNCTION api.consented_notice(uuid,text,text,uuid,integer,bigint,boolean) FROM PUBLIC;
CREATE OR REPLACE VIEW data.audit_logs WITH (security_barrier=true) AS
SELECT
  event.event_id::text AS id,
  COALESCE(event.level, 'INFO') AS level,
  COALESCE(NULLIF(event.source, ''), 'backend')::VARCHAR AS source,
  COALESCE(NULLIF(NULLIF(event.source_name, ''), '-'),
    NULLIF(event.source, ''), '后端服务')::VARCHAR AS source_name,
  event.action AS event_type,
  COALESCE(event.summary, event.action) AS summary,
  COALESCE('[' || event.actor_tenant_code || ']' || event.actor_login_name || coalesce('([' || event.subject_tenant_code || ']' || event.subject_login_name || ')',''), NULLIF(event.actor_name, ''), NULLIF(event.actor_id,''), CASE WHEN event.detail->>'actorType'='system' THEN 'System' END)::VARCHAR AS username,
  event.ip,
  event.detail::text AS detail,
  event.created_at_ms AS timestamp,
  event.fingerprint,
  event.related_resource
FROM audit.audit_event AS event
WHERE event.tenant_id=data.session_tenant() AND CASE (SELECT api.audit_reader_is_admin())
  WHEN true THEN true
  WHEN false THEN event.actor_tenant_id=event.tenant_id AND event.actor_id=nullif(current_setting('adms.actor_id',true),'')
  ELSE false END;
