-- 客户用户和运营申请人共享申请队列；运营提案另存授权来源，不向浏览器公开 UUID。
ALTER TABLE data.tenant_code_requests ADD COLUMN operator_tenant uuid REFERENCES data.tenants(id),
    ADD COLUMN proposal_role text, ADD COLUMN assignment_revision bigint,
    ADD CONSTRAINT customer_proposal_source CHECK ((operator_tenant IS NULL AND proposal_role IS NULL AND assignment_revision IS NULL)
        OR (operator_tenant IS NOT NULL AND operator_tenant<>tenant_id AND proposal_role IS NOT NULL AND assignment_revision IS NOT NULL AND assignment_revision>0));

CREATE FUNCTION data.operator_action_departments(feature text,endpoint text) RETURNS TABLE(role_id text,department_id text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    WITH RECURSIVE tree(rid,did) AS (
        SELECT r.id,g.id FROM data.tenants t
        JOIN data.iam_user_role_bindings b ON b.tenant_id=t.id AND b.user_id=nullif(current_setting('adms.actor_id',true),'')
        JOIN data.iam_roles r ON (r.tenant_id,r.id,r.group_id)=(b.tenant_id,b.role_id,b.group_id) AND r.data_scope=2
        JOIN data.iam_user_groups g ON (g.tenant_id,g.id)=(b.tenant_id,b.group_id) AND g.status AND NOT g.hidden
        JOIN data.iam_user_group_members m ON (m.tenant_id,m.user_id,m.group_id)=(b.tenant_id,b.user_id,b.group_id)
        JOIN data.principal_role_features f ON (f.tenant_id,f.user_id,f.role_id)=(b.tenant_id,b.user_id,b.role_id)
        JOIN data.iam_feature_api_links l ON l.feature_key=f.feature_key
        JOIN data.iam_role_effective_api_grants e ON (e.role_id,e.api_code)=(r.id,l.api_code)
        WHERE t.id=data.session_tenant() AND t.enabled AND t.is_system AND f.feature_key=feature
          AND l.api_code=endpoint
        UNION SELECT p.rid,g.id FROM tree p JOIN data.iam_user_groups g ON g.parent_id=p.did AND g.tenant_id=data.session_tenant() AND g.status AND NOT g.hidden
    ) SELECT rid::text,did::text FROM tree;
$$;
REVOKE ALL ON FUNCTION data.operator_action_departments(text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION data.customer_transfer_departments() RETURNS TABLE(role_id text,department_id text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$ SELECT * FROM data.operator_action_departments('feature.system.customer-operations.transfer','POST:/api/v1/tenant/customers/{id}/transfer'); $$;

CREATE FUNCTION data.lock_customer_code_proposer(realm uuid, actor text, customer uuid, expected_revision bigint, original_role text) RETURNS text
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE department text; parent text; rid text; visited text[]:='{}';
BEGIN
    SELECT a.department_id INTO department FROM data.customer_asset_assignments a
      WHERE a.customer_id=customer AND a.operator_tenant=realm AND a.revision=expected_revision FOR SHARE;
    WHILE department IS NOT NULL AND NOT department=ANY(visited) LOOP
        SELECT g.parent_id INTO parent FROM data.iam_user_groups g WHERE g.tenant_id=realm AND g.id=department AND g.status AND NOT g.hidden FOR SHARE;
        IF NOT FOUND THEN RETURN NULL; END IF;
        SELECT r.id INTO rid FROM data.tenants t JOIN data.iam_users u ON u.tenant_id=t.id AND u.status
          JOIN data.iam_user_role_bindings b ON (b.tenant_id,b.user_id)=(u.tenant_id,u.id)
          JOIN data.iam_roles r ON (r.tenant_id,r.id,r.group_id)=(b.tenant_id,b.role_id,b.group_id) AND r.status AND r.data_scope=2
          JOIN data.iam_user_group_members m ON (m.tenant_id,m.user_id,m.group_id)=(b.tenant_id,b.user_id,b.group_id)
          JOIN data.iam_role_feature_grants f ON f.role_id=r.id AND f.feature_key='feature.system.customer-operations.propose-code'
          JOIN data.tenant_package_features pf ON (pf.package_id,pf.feature_key)=(t.package_id,f.feature_key)
          JOIN data.iam_feature_api_links l ON l.feature_key=f.feature_key AND l.api_code='POST:/api/v1/tenant/customers/{id}/code-requests'
          JOIN data.iam_role_effective_api_grants e ON (e.role_id,e.api_code)=(r.id,l.api_code)
          WHERE t.id=realm AND t.is_system AND t.enabled AND u.id=actor AND b.group_id=department AND (original_role IS NULL OR r.id=original_role)
          ORDER BY r.id LIMIT 1 FOR SHARE OF t,u,b,r,m,f,pf,l,e;
        IF FOUND THEN RETURN rid; END IF;
        visited:=array_append(visited,department); department:=parent;
    END LOOP;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION data.lock_customer_code_proposer(uuid,text,uuid,bigint,text) FROM PUBLIC;

CREATE FUNCTION data.insert_code_proposal(t data.tenants,actor text,p_old text,p_new text,p_reason text,operator_realm uuid,rid text,revision bigint) RETURNS uuid
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE req uuid;
BEGIN
    IF p_new IS NULL OR p_old IS NULL OR p_new=p_old OR p_new COLLATE "C" !~ '^[A-Za-z][A-Za-z0-9_-]{0,47}$'
        OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
    IF p_old<>t.code THEN RAISE EXCEPTION 'stale tenant'; END IF;
    UPDATE data.tenant_code_requests SET state=CASE WHEN expires_at<=clock_timestamp() THEN 'expired' ELSE 'stale' END,
        resolved_at=clock_timestamp() WHERE tenant_id=t.id AND state='pending' AND (expires_at<=clock_timestamp() OR epoch<>t.session_epoch
        OR (operator_tenant IS NOT NULL AND data.lock_customer_code_proposer(operator_tenant,applicant,tenant_id,assignment_revision,proposal_role) IS NULL));
    IF EXISTS (SELECT FROM data.tenant_code_requests WHERE tenant_id=t.id AND state='pending') THEN RAISE EXCEPTION 'pending request'; END IF;
    INSERT INTO data.tenant_code_requests(tenant_id,applicant,old_code,new_code,epoch,reason,operator_tenant,proposal_role,assignment_revision)
        VALUES(t.id,actor,t.code,p_new,t.session_epoch,btrim(p_reason),operator_realm,rid,revision) RETURNING id INTO req;
    PERFORM audit.append_command_audit('tenant.code.requested','tenant',t.id::text,jsonb_build_object('requestId',req,
        'applicant',actor,'operatorTenantId',operator_realm,'assignmentRevision',revision,'oldCode',t.code,'newCode',p_new,'reason',btrim(p_reason)),(extract(epoch FROM clock_timestamp())*1000)::bigint);
    RETURN req;
END; $$;

REVOKE ALL ON FUNCTION data.insert_code_proposal(data.tenants,text,text,text,text,uuid,text,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.request_tenant_code(p_old text,p_new text,p_reason text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE t data.tenants%ROWTYPE; actor text := current_setting('adms.actor_id',true);
BEGIN
    SELECT * INTO t FROM data.tenants WHERE id=data.session_tenant() AND enabled AND NOT is_system FOR UPDATE;
    IF NOT FOUND OR NOT data.lock_code_request_admin(t.id,actor) THEN RAISE insufficient_privilege; END IF;
    RETURN data.insert_code_proposal(t,actor,p_old,p_new,p_reason,NULL,NULL,NULL);
END $$;

CREATE FUNCTION api.request_customer_code(p_code text,p_new text,p_reason text,p_revision bigint) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE t data.tenants%ROWTYPE; realm uuid:=data.session_tenant(); actor text:=current_setting('adms.actor_id',true); rid text;
BEGIN
    SELECT c.* INTO t FROM data.tenants c JOIN data.customer_asset_assignments a ON a.customer_id=c.id AND a.operator_tenant=realm
      WHERE data.has_jurisdiction(c.id,actor,'manage') AND c.code=p_code AND c.enabled AND NOT c.is_system AND EXISTS (SELECT FROM data.operator_action_departments('feature.system.customer-operations.propose-code','POST:/api/v1/tenant/customers/{id}/code-requests') s WHERE s.department_id=a.department_id) FOR UPDATE OF c;
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    rid:=data.lock_customer_code_proposer(realm,actor,t.id,p_revision,NULL);
    IF rid IS NULL THEN RAISE insufficient_privilege; END IF;
    RETURN data.insert_code_proposal(t,actor,p_code,p_new,p_reason,realm,rid,p_revision);
END $$;
REVOKE ALL ON FUNCTION api.request_customer_code(text,text,text,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.resolve_tenant_code_request(p_id uuid,p_action text,p_reason text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE t data.tenants%ROWTYPE; q data.tenant_code_requests%ROWTYPE; actor text := current_setting('adms.actor_id',true); result text;
BEGIN
    IF p_action IS NULL OR p_action NOT IN ('approve','reject','withdraw') OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256
        OR p_reason ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
    IF p_action='withdraw' THEN
        IF data.session_tenant() IS NULL THEN RAISE insufficient_privilege; END IF;
    ELSIF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.platform_administrators WHERE id=actor) THEN RAISE insufficient_privilege; END IF;
    -- 一律先锁租户，再锁申请；撤回也不能探测其他租户的申请号。
    SELECT t0.* INTO STRICT t FROM data.tenants t0 JOIN data.tenant_code_requests q0 ON q0.tenant_id=t0.id
        WHERE q0.id=p_id AND (p_action<>'withdraw' OR (q0.operator_tenant IS NULL AND q0.tenant_id=data.session_tenant() AND q0.applicant=actor)) FOR UPDATE OF t0;
    SELECT * INTO STRICT q FROM data.tenant_code_requests WHERE id=p_id FOR UPDATE;
    IF q.state<>'pending' THEN RAISE EXCEPTION 'already resolved'; END IF;
    IF p_action<>'withdraw' AND actor=q.applicant THEN RAISE insufficient_privilege; END IF;
    IF q.expires_at<=clock_timestamp() THEN result:='expired';
    ELSIF NOT t.enabled OR q.epoch<>t.session_epoch OR q.old_code<>t.code THEN result:='stale';
    ELSIF p_action='approve' THEN
        IF (q.operator_tenant IS NULL AND NOT data.lock_code_request_admin(t.id,q.applicant)) OR (q.operator_tenant IS NOT NULL AND data.lock_customer_code_proposer(q.operator_tenant,q.applicant,t.id,q.assignment_revision,q.proposal_role) IS NULL) THEN result:='stale';
        ELSE
            PERFORM api.rename_tenant(t.id,q.old_code,q.new_code,q.epoch,btrim(p_reason));
            result:='approved';
        END IF;
    ELSE result:=CASE p_action WHEN 'reject' THEN 'rejected' ELSE 'withdrawn' END; END IF;
    UPDATE data.tenant_code_requests SET state=result,resolved_by=actor,resolved_at=clock_timestamp(),resolution=btrim(p_reason) WHERE id=p_id;
    PERFORM audit.append_command_audit('tenant.code.request.resolved','tenant',t.id::text,jsonb_build_object('requestId',q.id,
        'state',result,'oldCode',q.old_code,'newCode',q.new_code,'applicant',q.applicant,'operatorTenantId',q.operator_tenant,'reason',btrim(p_reason)),(extract(epoch FROM clock_timestamp())*1000)::bigint);
    RETURN result;
END; $$;

CREATE OR REPLACE FUNCTION api.tenant_code_requests(p_limit integer,p_offset integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); actor text:=current_setting('adms.actor_id',true); items jsonb; n bigint;
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000000 THEN RAISE invalid_parameter_value; END IF;
    IF realm IS NULL THEN
        IF NOT EXISTS (SELECT FROM data.platform_administrators WHERE id=actor) THEN RAISE insufficient_privilege; END IF;
    ELSIF NOT data.lock_code_request_grant(realm,actor,'GET:/api/v1/tenant/code-requests') THEN RAISE insufficient_privilege; END IF;
    SELECT count(*) INTO n FROM data.tenant_code_requests WHERE realm IS NULL OR tenant_id=realm;
    SELECT coalesce(jsonb_agg(v ORDER BY created_at DESC,id),'[]') INTO items FROM
        (SELECT q.created_at,q.id,jsonb_build_object('id',q.id,'oldCode',q.old_code,'newCode',q.new_code,
            'reason',q.reason,'applicant',u.username,'mine',q.applicant=actor,'createdAt',q.created_at,'expiresAt',q.expires_at,
            'state',CASE WHEN q.state='pending' AND q.expires_at<=clock_timestamp() THEN 'expired'
                WHEN q.state='pending' AND q.epoch<>t.session_epoch THEN 'stale' ELSE q.state END,
            'resolution',q.resolution) v FROM data.tenant_code_requests q JOIN data.tenants t ON t.id=q.tenant_id
            LEFT JOIN data.iam_users u ON (u.tenant_id,u.id)=(coalesce(q.operator_tenant,q.tenant_id),q.applicant)
            WHERE realm IS NULL OR q.tenant_id=realm ORDER BY q.created_at DESC,q.id LIMIT p_limit OFFSET p_offset) page;
    RETURN jsonb_build_object('list',items,'total',n);
END; $$;

CREATE FUNCTION api.provision_proposal_supervisor(p_department text,p_username text,p_reason text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE uid text; rid text; realm uuid; role_code text:='operator-propose-'||p_department; ts bigint:=(extract(epoch FROM clock_timestamp())*1000)::bigint;
    feature constant text:='feature.system.customer-operations.propose-code'; endpoint constant text:='POST:/api/v1/tenant/customers/{id}/code-requests';
BEGIN
    uid:=api.provision_transfer_supervisor(p_department,p_username,p_reason);
    SELECT t.id INTO STRICT realm FROM data.tenants t JOIN data.tenant_package_features pf ON pf.package_id=t.package_id AND pf.feature_key=feature WHERE t.is_system AND t.enabled FOR SHARE OF t,pf;
    SELECT id INTO rid FROM data.iam_roles WHERE tenant_id=realm AND code=role_code AND group_id=p_department AND data_scope=2 AND system_builtin AND status AND NOT(editable OR deletable OR assignable) FOR SHARE;
    IF NOT FOUND THEN
        rid:=gen_random_uuid()::text;
        INSERT INTO data.iam_roles(tenant_id,id,name,code,group_id,data_scope,system_builtin,editable,deletable,assignable,created_at,updated_at) VALUES(realm,rid,'部门客户改码提案',role_code,p_department,2,true,false,false,false,ts,ts);
        INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES(rid,feature,ts);
        INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) VALUES(rid,endpoint,ts);
    ELSIF (SELECT array_agg(feature_key::text) FROM data.iam_role_feature_grants WHERE role_id=rid) IS DISTINCT FROM ARRAY[feature]
       OR (SELECT array_agg(api_code::text) FROM data.iam_role_effective_api_grants WHERE role_id=rid) IS DISTINCT FROM ARRAY[endpoint]
       OR EXISTS (SELECT FROM data.iam_role_api_overrides WHERE role_id=rid) THEN RAISE insufficient_privilege;
    END IF;
    INSERT INTO data.iam_user_role_bindings(tenant_id,user_id,role_id,group_id,created_at) VALUES(realm,uid,rid,p_department,ts);
    PERFORM audit.append_command_audit('operator.proposal.authorized','user',uid,jsonb_build_object('departmentId',p_department,'roleId',rid,'reason',btrim(p_reason)),ts);
    RETURN uid;
END $$;
REVOKE ALL ON FUNCTION api.provision_proposal_supervisor(text,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.operator_customer_directory(p_query text,p_enabled boolean,p_limit integer,p_offset bigint)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    WITH page AS MATERIALIZED (
        SELECT data.operator_customer_page('feature.system.customer-operations.view','GET:/api/v1/tenant/customers',NULL,p_query,p_enabled,p_limit,p_offset) AS payload
    ), transferable AS MATERIALIZED (SELECT DISTINCT department_id FROM data.customer_transfer_departments()),
    proposals AS MATERIALIZED (SELECT DISTINCT department_id FROM data.operator_action_departments('feature.system.customer-operations.propose-code','POST:/api/v1/tenant/customers/{id}/code-requests'))
    SELECT jsonb_set(payload,'{list}',coalesce((
        SELECT jsonb_agg(item || jsonb_build_object('canProposeCode',c.enabled AND EXISTS (SELECT FROM proposals p WHERE p.department_id=a.department_id),'canTransfer',EXISTS (SELECT FROM transferable x WHERE x.department_id=a.department_id),'activeAccountCount',(
            SELECT count(*) FROM data.iam_users u WHERE u.tenant_id=c.id AND u.status
        )) ORDER BY position)
        FROM jsonb_array_elements(payload->'list') WITH ORDINALITY AS rows(item,position)
        JOIN data.tenants c ON c.code=item->>'code' JOIN data.customer_asset_assignments a ON a.customer_id=c.id AND a.operator_tenant=data.session_tenant()
    ),'[]'::jsonb)) FROM page;
$$;
