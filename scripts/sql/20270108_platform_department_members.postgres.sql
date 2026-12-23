-- 平台组织管理只返回选定部门的成员摘要，不签发客户会话或开放客户业务。
CREATE FUNCTION api.platform_department_members(p_tenant uuid,p_group text,p_offset bigint,p_limit bigint,p_keyword text,p_status boolean)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor text:=nullif(current_setting('adms.actor_id',true),''); tenant_code text; result jsonb;
BEGIN
 IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.platform_administrators WHERE id=actor) THEN RAISE insufficient_privilege; END IF;
 IF p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 99999900 OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 OR p_keyword IS NULL OR length(p_keyword)>128 OR p_keyword ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
 SELECT t.code INTO STRICT tenant_code FROM data.tenants t JOIN data.iam_user_groups g ON g.tenant_id=t.id WHERE t.id=p_tenant AND g.id=p_group FOR SHARE OF t,g;
 WITH members AS (SELECT u.id,u.username,u.status,m.primary_group AS "primaryGroup",false AS "canReadDetail" FROM data.iam_user_group_members m
   JOIN data.iam_users u ON (u.tenant_id,u.id)=(m.tenant_id,m.user_id) WHERE (m.tenant_id,m.group_id)=(p_tenant,p_group)
   AND strpos(lower(u.username),lower(p_keyword))>0 AND (p_status IS NULL OR u.status=p_status)),
 page AS (SELECT * FROM members ORDER BY username,id LIMIT p_limit OFFSET p_offset)
 SELECT jsonb_build_object('total',(SELECT count(*) FROM members),'list',coalesce((SELECT jsonb_agg(to_jsonb(p) ORDER BY username,id) FROM page p),'[]'::jsonb)) INTO result;
 PERFORM audit.append_command_audit('iam.department.members.read','department',p_group,jsonb_build_object('targetTenantId',p_tenant,'targetTenantCode',tenant_code), (extract(epoch FROM clock_timestamp())*1000)::bigint);
 RETURN result;
END $$;
REVOKE ALL ON FUNCTION api.platform_department_members(uuid,text,bigint,bigint,text,boolean) FROM PUBLIC;
