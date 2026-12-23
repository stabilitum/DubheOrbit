-- 辖区独立于客户运营分配，只能由平台超管通过具名变更单调整。
ALTER TABLE data.iam_users ADD jurisdiction_version bigint NOT NULL DEFAULT 1 CHECK (jurisdiction_version>0);
ALTER TABLE data.tenants ADD jurisdiction_version bigint NOT NULL DEFAULT 1 CHECK (jurisdiction_version>0);
CREATE TABLE data.platform_jurisdictions (
    customer_id uuid NOT NULL REFERENCES data.tenants(id),
    operator_id text NOT NULL REFERENCES data.iam_users(id),
    duty text NOT NULL CHECK (duty IN ('manage','audit')),
    PRIMARY KEY(customer_id,operator_id)
);
CREATE INDEX platform_jurisdiction_operator ON data.platform_jurisdictions(operator_id,duty,customer_id);
CREATE TABLE data.platform_jurisdiction_orders (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    customer_id uuid NOT NULL REFERENCES data.tenants(id),
    operator_id text NOT NULL,
    actor_id text NOT NULL,
    previous_duty text,
    duty text,
    reason text NOT NULL,
    version bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE(customer_id,version)
);
ALTER TABLE data.platform_jurisdictions ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.platform_jurisdictions FORCE ROW LEVEL SECURITY;
ALTER TABLE data.platform_jurisdiction_orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.platform_jurisdiction_orders FORCE ROW LEVEL SECURITY;
CREATE POLICY jurisdiction_maintainer ON data.platform_jurisdictions TO CURRENT_USER USING (true) WITH CHECK (true);
CREATE POLICY jurisdiction_order_maintainer ON data.platform_jurisdiction_orders TO CURRENT_USER USING (true) WITH CHECK (true);

CREATE FUNCTION data.has_jurisdiction(customer uuid, member_id text, purpose text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT EXISTS (
        SELECT FROM data.platform_jurisdictions j JOIN data.iam_users u ON u.id=j.operator_id AND u.status
        JOIN data.tenants sys ON sys.id=u.tenant_id AND sys.enabled AND sys.is_system
        JOIN data.tenants c ON c.id=j.customer_id AND NOT c.is_system
        WHERE j.customer_id=customer AND j.operator_id=member_id AND j.duty=purpose
    )
$$;
REVOKE ALL ON FUNCTION data.has_jurisdiction(uuid,text,text) FROM PUBLIC;

CREATE FUNCTION api.change_platform_jurisdiction(customer uuid, epoch bigint, expected bigint, member_id text,
    purpose text, enabled boolean, reason text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor text:=nullif(current_setting('adms.actor_id',true),''); previous text; ticket uuid; revision bigint;
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.platform_administrators WHERE id=actor)
        THEN RAISE insufficient_privilege; END IF;
    IF purpose IS NULL OR purpose NOT IN ('manage','audit') OR enabled IS NULL OR reason IS NULL
      OR length(btrim(reason)) NOT BETWEEN 1 AND 256 OR reason ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
    SELECT jurisdiction_version INTO STRICT revision FROM data.tenants WHERE id=customer AND NOT is_system
      AND session_epoch=epoch FOR UPDATE;
    IF expected IS DISTINCT FROM revision THEN RAISE EXCEPTION '辖区已变化'; END IF;
    PERFORM FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id AND t.is_system AND t.enabled
      WHERE u.id=member_id AND NOT u.bootstrap_admin AND (u.status OR NOT change_platform_jurisdiction.enabled) FOR UPDATE OF u;
    IF NOT FOUND THEN RAISE no_data_found; END IF;
    SELECT duty INTO previous FROM data.platform_jurisdictions WHERE customer_id=customer AND operator_id=member_id;
    IF enabled THEN
        IF previous IS NOT DISTINCT FROM purpose THEN RAISE invalid_parameter_value; END IF;
        INSERT INTO data.platform_jurisdictions(customer_id,operator_id,duty) VALUES(customer,member_id,purpose)
          ON CONFLICT(customer_id,operator_id) DO UPDATE SET duty=excluded.duty;
    ELSE
        IF previous IS DISTINCT FROM purpose THEN RAISE EXCEPTION '原辖区已变化'; END IF;
        DELETE FROM data.platform_jurisdictions WHERE customer_id=customer AND operator_id=member_id;
    END IF;
    UPDATE data.tenants SET jurisdiction_version=jurisdiction_version+1 WHERE id=customer RETURNING jurisdiction_version INTO revision;
    UPDATE data.iam_users SET jurisdiction_version=jurisdiction_version+1 WHERE id=member_id;
    INSERT INTO data.platform_jurisdiction_orders(customer_id,operator_id,actor_id,previous_duty,duty,reason,version)
      VALUES(customer,member_id,actor,previous,CASE WHEN enabled THEN purpose END,btrim(reason),revision) RETURNING id INTO ticket;
    PERFORM audit.append_command_audit('platform.jurisdiction.changed','jurisdiction_order',ticket::text,
      jsonb_build_object('targetTenantId',customer,'operatorId',member_id,'previous',previous,
        'duty',CASE WHEN enabled THEN purpose END,'reason',btrim(reason),'jurisdictionVersion',revision),
      (extract(epoch FROM clock_timestamp())*1000)::bigint);
    RETURN jsonb_build_object('orderId',ticket,'jurisdictionVersion',revision::text);
END $$;
REVOKE ALL ON FUNCTION api.change_platform_jurisdiction(uuid,bigint,bigint,text,text,boolean,text) FROM PUBLIC;

CREATE FUNCTION api.platform_jurisdictions(customer uuid) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE result jsonb;
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.platform_administrators
       WHERE id=nullif(current_setting('adms.actor_id',true),'')) THEN RAISE insufficient_privilege; END IF;
    SELECT jsonb_build_object('version',t.jurisdiction_version::text,'members',coalesce((
       SELECT jsonb_agg(jsonb_build_object('id',j.operator_id,'name',u.username,'duty',j.duty) ORDER BY u.username)
       FROM data.platform_jurisdictions j JOIN data.iam_users u ON u.id=j.operator_id WHERE j.customer_id=t.id
    ),'[]'::jsonb)) INTO STRICT result FROM data.tenants t WHERE t.id=customer AND NOT t.is_system;
    RETURN result;
END $$;
REVOKE ALL ON FUNCTION api.platform_jurisdictions(uuid) FROM PUBLIC;
