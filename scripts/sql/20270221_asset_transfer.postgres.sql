-- 同部门转移无须审批。当前负责人和具备范围管理权的主管在同一锁内交接。
CREATE FUNCTION api.transfer_device_owner(p_device text,p_revision bigint,p_previous text,p_owner text,p_reason text)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); actor text:=nullif(current_setting('adms.actor_id',true),'');
    device data.devices%ROWTYPE; revision bigint;
BEGIN
    IF p_revision IS NULL OR p_revision<1 OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]'
      OR p_owner IS NULL OR p_previous IS NULL OR p_owner=p_previous THEN RAISE invalid_parameter_value; END IF;
    PERFORM FROM data.tenants WHERE id=realm AND enabled AND NOT is_system FOR UPDATE;
    IF NOT FOUND OR NOT data.lock_device_action(p_device,'POST:/api/v1/my-assets/devices/{id}/transfer','manage')
      THEN RAISE insufficient_privilege; END IF;
    SELECT * INTO STRICT device FROM data.devices WHERE (tenant_id,id)=(realm,p_device) FOR UPDATE;
    IF device.ownership_version<>p_revision OR device.owner_id IS DISTINCT FROM p_previous OR device.ownership_state<>'OWNED' THEN
        RAISE EXCEPTION '资产归属已变化' USING ERRCODE='AD409';
    END IF;
    IF actor<>device.owner_id AND NOT EXISTS (
        SELECT FROM data.principal_role_features f JOIN data.iam_roles r ON r.id=f.role_id
        JOIN data.asset_creation_departments g ON (g.tenant_id,g.id)=(realm,device.department_id)
        WHERE (f.tenant_id,f.user_id)=(realm,actor) AND r.tenant_role_key IN ('tenant.owner','tenant.admin','dept.manager')
    ) THEN RAISE insufficient_privilege; END IF;
    IF NOT data.asset_owner_eligible(realm,device.department_id,p_owner)
      OR data.asset_user_department(realm,p_owner) IS DISTINCT FROM device.department_id THEN
        RAISE EXCEPTION '新负责人须为本部门有效成员' USING ERRCODE='22023';
    END IF;
    PERFORM set_config('adms.ownership_reason',btrim(p_reason),true);
    DELETE FROM data.asset_co_owners WHERE (tenant_id,device_id,user_id)=(realm,p_device,p_owner);
    UPDATE data.devices SET owner_id=p_owner,custodian_id=NULL,interim_until=NULL
        WHERE (tenant_id,id)=(realm,p_device) RETURNING ownership_version INTO STRICT revision;
    RETURN revision;
END $$;
REVOKE ALL ON FUNCTION api.transfer_device_owner(text,bigint,text,text,text) FROM PUBLIC;
