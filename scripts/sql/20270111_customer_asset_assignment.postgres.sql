-- 运营归属不产生客户内部权限；撤回后保留版本，防止旧表单重新认领。
CREATE TABLE data.customer_asset_assignments (
    customer_id uuid PRIMARY KEY REFERENCES data.tenants(id),
    operator_tenant uuid NOT NULL REFERENCES data.tenants(id),
    department_id text,
    employee_id text,
    revision bigint NOT NULL CHECK (revision > 0),
    CHECK (customer_id <> operator_tenant AND (employee_id IS NULL OR department_id IS NOT NULL)),
    FOREIGN KEY (operator_tenant, department_id) REFERENCES data.iam_user_groups(identity_scope,id),
    FOREIGN KEY (operator_tenant, employee_id) REFERENCES data.iam_users(tenant_id,id)
);
CREATE INDEX customer_asset_department ON data.customer_asset_assignments(operator_tenant,department_id) WHERE department_id IS NOT NULL;
CREATE INDEX customer_asset_employee ON data.customer_asset_assignments(operator_tenant,employee_id) WHERE employee_id IS NOT NULL;
ALTER TABLE data.customer_asset_assignments ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.customer_asset_assignments FORCE ROW LEVEL SECURITY;
CREATE POLICY assignment_owner ON data.customer_asset_assignments TO CURRENT_USER USING (true) WITH CHECK (true);

-- 仅平台管理域可直接分配。目标按永久标识上锁；初次写、转交、撤回和审计共用一个事务。
CREATE FUNCTION api.assign_customer_asset(p_customer uuid,p_epoch bigint,p_revision bigint,p_department text,p_employee text,p_reason text)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor text:=nullif(current_setting('adms.actor_id',true),''); system_id uuid; customer data.tenants%ROWTYPE;
    previous data.customer_asset_assignments%ROWTYPE; next_revision bigint;
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.platform_administrators WHERE id=actor) THEN RAISE insufficient_privilege; END IF;
    IF p_revision IS NULL OR p_revision<0 OR (p_employee IS NOT NULL AND p_department IS NULL)
        OR length(p_department) NOT BETWEEN 1 AND 64 OR length(p_employee) NOT BETWEEN 1 AND 64
        OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
    SELECT id INTO STRICT system_id FROM data.tenants WHERE is_system AND enabled;
    SELECT * INTO STRICT customer FROM data.tenants WHERE id=p_customer AND NOT is_system FOR UPDATE;
    IF customer.session_epoch IS DISTINCT FROM p_epoch THEN RAISE EXCEPTION '租户状态已变更'; END IF;
    SELECT * INTO previous FROM data.customer_asset_assignments WHERE customer_id=p_customer;
    IF coalesce(previous.revision,0)<>p_revision THEN RAISE EXCEPTION '客户分配已变更'; END IF;
    IF (previous.department_id,previous.employee_id) IS NOT DISTINCT FROM (p_department,p_employee) THEN RAISE invalid_parameter_value; END IF;
    IF p_department IS NOT NULL THEN
        PERFORM FROM data.iam_user_groups WHERE tenant_id=system_id AND id=p_department AND status AND NOT hidden FOR SHARE;
        IF NOT FOUND THEN RAISE no_data_found; END IF;
    END IF;
    IF p_employee IS NOT NULL THEN
        PERFORM FROM data.iam_users u JOIN data.iam_user_group_members m ON (m.tenant_id,m.user_id)=(u.tenant_id,u.id)
            WHERE u.tenant_id=system_id AND u.id=p_employee AND u.status AND m.group_id=p_department FOR SHARE OF u,m;
        IF NOT FOUND THEN RAISE no_data_found; END IF;
    END IF;
    next_revision:=p_revision+1;
    INSERT INTO data.customer_asset_assignments(customer_id,operator_tenant,department_id,employee_id,revision) VALUES (p_customer,system_id,p_department,p_employee,next_revision)
        ON CONFLICT (customer_id) DO UPDATE SET department_id=excluded.department_id,employee_id=excluded.employee_id,revision=excluded.revision;
    PERFORM audit.append_command_audit('customer.asset.assign','tenant',customer.id::text,
        jsonb_build_object('targetTenantId',customer.id,'targetTenantCode',customer.code,'reason',btrim(p_reason),'revision',next_revision,
            'before',jsonb_build_object('departmentId',previous.department_id,'employeeId',previous.employee_id),
            'after',jsonb_build_object('departmentId',p_department,'employeeId',p_employee)),(extract(epoch FROM clock_timestamp())*1000)::bigint);
    RETURN next_revision;
END $$;
REVOKE ALL ON FUNCTION api.assign_customer_asset(uuid,bigint,bigint,text,text,text) FROM PUBLIC;

-- 查询同样限制在平台角色；对外仅返回业务代码、部门和员工，不返回租户主键。
CREATE FUNCTION api.customer_asset_assignment(p_customer uuid) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE result jsonb;
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.platform_administrators
        WHERE id=nullif(current_setting('adms.actor_id',true),'')) THEN RAISE insufficient_privilege; END IF;
    SELECT jsonb_build_object('operatorCode',s.code,'revision',coalesce(a.revision,0)::text,
        'departmentId',a.department_id,'departmentName',g.name,'employeeId',a.employee_id,'employeeName',u.username)
    INTO STRICT result FROM data.tenants c JOIN data.tenants s ON s.is_system AND s.enabled
    LEFT JOIN data.customer_asset_assignments a ON a.customer_id=c.id
    LEFT JOIN data.iam_user_groups g ON (g.tenant_id,g.id)=(a.operator_tenant,a.department_id)
    LEFT JOIN data.iam_users u ON (u.tenant_id,u.id)=(a.operator_tenant,a.employee_id)
    WHERE c.id=p_customer AND NOT c.is_system;
    RETURN result;
END $$;
REVOKE ALL ON FUNCTION api.customer_asset_assignment(uuid) FROM PUBLIC;
