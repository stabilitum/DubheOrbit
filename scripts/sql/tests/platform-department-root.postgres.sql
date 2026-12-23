-- 平台操作与租户组织权限分别校验；只授予接口执行权，不给运行角色写表权。
BEGIN;
CREATE ROLE fixture_root_writer NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA data,api TO fixture_root_writer;
GRANT SELECT ON data.tenants,data.iam_user_groups,data.iam_users,data.iam_roles,data.iam_user_role_bindings,
    data.iam_user_group_members,data.platform_administrators,data.platform_department_directory TO fixture_root_writer;
GRANT EXECUTE ON FUNCTION data.session_tenant() TO fixture_root_writer;
GRANT EXECUTE ON FUNCTION api.create_platform_department(uuid,bigint,text,text,text,integer,boolean,text,text) TO fixture_root_writer;
GRANT EXECUTE ON FUNCTION api.platform_department_members(uuid,text,bigint,bigint,text,boolean) TO fixture_root_writer;
GRANT EXECUTE ON FUNCTION api.edit_platform_department(uuid,bigint,text,text,integer,text,text,integer,text,text) TO fixture_root_writer;
GRANT EXECUTE ON FUNCTION api.move_platform_department(uuid,bigint,text,text,text,text) TO fixture_root_writer;
GRANT EXECUTE ON FUNCTION api.create_customer_iam_user(uuid,bigint,jsonb,text), api.import_customer_iam_user(uuid,bigint,text,bigint,jsonb,text), api.role_member_directory(uuid,text,boolean,text,text,bigint,bigint) TO fixture_root_writer;
GRANT EXECUTE ON FUNCTION api.platform_iam_directory(uuid,text,text,boolean,bigint,bigint),
    api.change_customer_iam(uuid,bigint,text,text,text,bigint,jsonb,text) TO fixture_root_writer;
SET LOCAL ROLE fixture_root_writer;
DO $$
DECLARE target record; sys record; root text; second_root text; child text; leaf text; uid text; rid text; rev bigint; result jsonb;
BEGIN
 SELECT id,session_epoch INTO STRICT target FROM data.tenants WHERE code='default';
 SELECT id,session_epoch INTO STRICT sys FROM data.tenants WHERE is_system;
 IF EXISTS(SELECT FROM data.platform_department_directory) THEN RAISE EXCEPTION '匿名可读平台部门目录'; END IF;
 BEGIN
   PERFORM api.create_platform_department(target.id,target.session_epoch,'甲部','ops','','0',true,'测试',NULL);
   RAISE EXCEPTION '匿名可新增顶级部门';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
 PERFORM set_config('adms.tenant_id',target.id::text,true);
 IF EXISTS(SELECT FROM data.platform_department_directory) THEN RAISE EXCEPTION '客户域读到平台目录'; END IF;
 BEGIN
   PERFORM api.platform_department_members(sys.id,'grp-root-admins',0,20,'',NULL);
   RAISE EXCEPTION '客户域读到平台名册';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN
   PERFORM api.create_platform_department(target.id,target.session_epoch,'甲部','ops','',0,true,'测试',NULL);
   RAISE EXCEPTION '租户上下文可新建顶级部门';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 PERFORM set_config('adms.tenant_id','',true);
 -- 平台域直读 IAM 表需要显式作用域；函数本身仍按 actor/tenant 上下文校验平台权限。
 PERFORM set_config('adms.platform_scope','true',true);
 IF (api.platform_department_members(sys.id,'grp-root-admins',0,10,'admin',true)->'list'->0->>'id') IS DISTINCT FROM 'user-bootstrap-admin' THEN RAISE EXCEPTION '系统租户名册不符'; END IF;
 IF (api.platform_department_members(sys.id,'grp-root-admins',0,10,'admin',false)->>'total') <> '0' THEN RAISE EXCEPTION '状态筛选失效'; END IF;
 BEGIN
   PERFORM api.platform_department_members(target.id,'grp-root-admins',0,10,'',NULL);
   RAISE EXCEPTION '跨公司拼接部门成功';
 EXCEPTION WHEN no_data_found THEN NULL; END;
 root:=api.create_platform_department(target.id,target.session_epoch,'甲部','ops','',0,true,'首次建立',NULL);
 -- 客户管理只接受平台身份；创建、绑定、撤权及乐观锁均使用所选客户。
 BEGIN PERFORM api.change_customer_iam(sys.id,sys.session_epoch,'roles','new','create',NULL,'{}','系统租户');
   RAISE EXCEPTION '系统租户可写' USING ERRCODE='XX000'; EXCEPTION WHEN no_data_found THEN NULL; END;
 PERFORM set_config('adms.tenant_id',target.id::text,true);
 BEGIN PERFORM api.change_customer_iam(target.id,target.session_epoch,'roles','new','create',NULL,'{}','身份错配');
   RAISE EXCEPTION '租户可调用平台写操作' USING ERRCODE='XX000'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 PERFORM set_config('adms.tenant_id','',true);
 rid:=api.change_customer_iam(target.id,target.session_epoch,'roles','new','create',NULL,
   jsonb_build_object('code','test-iam','name','测试角色','groupId',root,'enabled',true),'新建角色')->>'id';
 uid:=api.create_customer_iam_user(target.id,target.session_epoch,
   jsonb_build_object('code','test-iam-user','groupId',root,'enabled',true),'新建用户')->>'id';
 SELECT updated_at INTO STRICT rev FROM data.iam_users WHERE id=uid AND tenant_id=target.id;
 result:=api.change_customer_iam(target.id,target.session_epoch,'users',uid,'roles',rev,jsonb_build_object('keys',ARRAY[rid]),'授予角色');
 ASSERT result->'affected'->0->>'id'=uid AND result->'affected'->0->>'version'='0';
 IF api.role_member_directory(target.id,rid,false,'test-iam-user',root,10,0)#>>'{list,0,id}' IS DISTINCT FROM uid THEN RAISE EXCEPTION '所选客户成员目录遗漏已绑定账号'; END IF;
 BEGIN PERFORM api.import_customer_iam_user(target.id,target.session_epoch,uid,(SELECT updated_at FROM data.iam_users WHERE id=uid),jsonb_build_object('name','无效导入','keys',ARRAY['不存在的角色']),'导入校验'); RAISE check_violation; EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
 IF EXISTS (SELECT FROM data.iam_users WHERE id=uid AND nickname='无效导入') THEN RAISE EXCEPTION '角色分配失败后未回滚资料'; END IF;
 ASSERT api.platform_iam_directory(target.id,'users','test-iam-user',true,10,0)->'list'->0->'keys' = jsonb_build_array(rid);
 BEGIN PERFORM api.change_customer_iam(target.id,target.session_epoch,'users',uid,'status',rev,'{"enabled":false}','过期版本');
   RAISE EXCEPTION '陈旧账号可停用' USING ERRCODE='XX000'; EXCEPTION WHEN raise_exception THEN NULL; END;
 SELECT updated_at INTO STRICT rev FROM data.iam_roles WHERE id=rid AND tenant_id=target.id;
 BEGIN PERFORM api.change_customer_iam(target.id,target.session_epoch,'roles',rid,'features',rev,'{"keys":["unknown"]}','套餐越界');
   RAISE EXCEPTION '接受套餐外功能' USING ERRCODE='XX000'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 result:=api.change_customer_iam(target.id,target.session_epoch,'roles',rid,'properties',rev,
   jsonb_build_object('name','测试角色','groupId',root,'scope','DEPT_SUBTREE'),'修改范围');
 ASSERT result->'affected'->0->>'id'=uid AND result->'affected'->0->>'version'='1';
 ASSERT api.platform_iam_directory(target.id,'roles','test-iam',true,10,0)#>>'{list,0,scope}'='DEPT_SUBTREE';
 SELECT updated_at INTO STRICT rev FROM data.iam_roles WHERE id=rid AND tenant_id=target.id;
 result:=api.change_customer_iam(target.id,target.session_epoch,'roles',rid,'status',rev,'{"enabled":false}','停用角色');
 ASSERT result->'affected'->0->>'id'=uid AND result->'affected'->0->>'version'='2';
 SELECT updated_at INTO STRICT rev FROM data.iam_users WHERE id=uid AND tenant_id=target.id;
 PERFORM api.change_customer_iam(target.id,target.session_epoch,'users',uid,'delete',rev,'{}','删除临时账号');
 SELECT updated_at INTO STRICT rev FROM data.iam_roles WHERE id=rid AND tenant_id=target.id;
 PERFORM api.change_customer_iam(target.id,target.session_epoch,'roles',rid,'delete',rev,'{}','删除临时角色');
 second_root:=api.create_platform_department(target.id,target.session_epoch,'乙部','ops-b','',5,true,'同时运营',NULL);
 child:=api.create_platform_department(target.id,target.session_epoch,'维修组','repairs','',0,true,'客户支持',root);
 IF NOT EXISTS(SELECT FROM data.iam_user_groups WHERE tenant_id=target.id AND parent_id=root AND code='repairs' AND depth=1 AND path='/ops/repairs' AND deletable) THEN RAISE EXCEPTION '子部门挂载或路径错误'; END IF;
 BEGIN
   PERFORM api.create_platform_department(sys.id,sys.session_epoch,'串绑','repairs','',0,true,'错配',root);
   RAISE EXCEPTION '允许跨租户父部门';
 EXCEPTION WHEN no_data_found THEN NULL; END;
 PERFORM api.create_platform_department(sys.id,sys.session_epoch,'系统部门','ops','',0,true,'代码按租户独立',NULL);
 IF NOT EXISTS(SELECT FROM data.platform_department_directory WHERE tenant_id=target.id AND id=root AND name='甲部') OR
    EXISTS(SELECT FROM data.platform_department_directory WHERE tenant_id=target.id AND name='系统部门') THEN RAISE EXCEPTION '平台目录丢失或混入其他租户部门'; END IF;
 IF NOT EXISTS(SELECT FROM data.iam_user_groups WHERE tenant_id=target.id AND id=root AND parent_id IS NULL AND depth=0 AND path='/ops' AND NOT deletable) THEN RAISE EXCEPTION '顶级部门归属或保护不正确'; END IF;
 BEGIN
   PERFORM api.create_platform_department(target.id,target.session_epoch,'重复','ops','',0,true,'重复',NULL);
   RAISE EXCEPTION '允许同租户复用编码';
 EXCEPTION WHEN unique_violation THEN NULL; END;
 BEGIN
   PERFORM api.create_platform_department(target.id,target.session_epoch+1,'过期','stale','',0,true,'陈旧表单',NULL);
   RAISE EXCEPTION '旧版本写入成功' USING ERRCODE='XX000';
 EXCEPTION WHEN raise_exception THEN NULL; END;
 PERFORM api.edit_platform_department(target.id,target.session_epoch,root,'甲部',0,'','运营一部',2,'东区','调整展示名称');
 IF NOT EXISTS (SELECT FROM data.platform_department_directory WHERE tenant_id=target.id AND id=root AND editable AND name='运营一部' AND sort_order=2 AND remark='东区' AND parent_id IS NULL AND code='ops') THEN RAISE EXCEPTION '属性未保存或部门结构改变'; END IF;
 BEGIN PERFORM api.edit_platform_department(target.id,target.session_epoch,root,'甲部',0,'','陈旧',0,'','并发'); RAISE EXCEPTION '允许覆盖新值' USING ERRCODE='XX000'; EXCEPTION WHEN raise_exception THEN NULL; END;
 BEGIN PERFORM api.edit_platform_department(sys.id,sys.session_epoch,root,'运营一部',2,'东区','串绑',0,'','错配'); RAISE EXCEPTION '允许跨租户拼接部门'; EXCEPTION WHEN no_data_found THEN NULL; END;
 BEGIN PERFORM api.edit_platform_department(sys.id,sys.session_epoch,'grp-root-admins','管理员',0,'','被修改',0,'','受保护部门'); RAISE EXCEPTION '可编辑内置部门'; EXCEPTION WHEN no_data_found THEN NULL; END;
 leaf:=api.create_platform_department(target.id,target.session_epoch,'售后','after_sales','',0,true,'验证子树',child);
 BEGIN PERFORM api.move_platform_department(target.id,target.session_epoch,root,NULL,second_root,'移动顶级'); RAISE EXCEPTION '允许移动根'; EXCEPTION WHEN no_data_found THEN NULL; END;
 BEGIN PERFORM api.move_platform_department(target.id,target.session_epoch,child,root,leaf,'成环'); RAISE EXCEPTION '允许移入后代'; EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
 BEGIN PERFORM api.move_platform_department(sys.id,sys.session_epoch,child,root,second_root,'跨公司'); RAISE EXCEPTION '允许跨公司移动'; EXCEPTION WHEN no_data_found THEN NULL; END;
 BEGIN PERFORM api.move_platform_department(target.id,target.session_epoch,child,second_root,second_root,'旧父节点'); RAISE EXCEPTION '陈旧表单生效' USING ERRCODE='XX000'; EXCEPTION WHEN raise_exception THEN NULL; END;
 PERFORM api.move_platform_department(target.id,target.session_epoch,child,root,second_root,'移交维修组');
 IF NOT EXISTS(SELECT FROM data.iam_user_groups WHERE id=child AND parent_id=second_root AND depth=1 AND path='/ops-b/repairs') OR
    NOT EXISTS(SELECT FROM data.iam_user_groups WHERE id=leaf AND parent_id=child AND depth=2 AND path='/ops-b/repairs/after_sales') OR
    NOT EXISTS(SELECT FROM data.tenants WHERE id=target.id AND session_epoch=target.session_epoch+1) OR
    NOT EXISTS(SELECT FROM data.tenants WHERE id=sys.id AND session_epoch=sys.session_epoch) THEN RAISE EXCEPTION '移动后树或会话版本不符'; END IF;
 BEGIN PERFORM api.move_platform_department(target.id,target.session_epoch,child,second_root,root,'陈旧代次'); RAISE EXCEPTION '旧代次仍可移动' USING ERRCODE='XX000'; EXCEPTION WHEN raise_exception THEN NULL; END;
 PERFORM set_config('adms.tenant_id',target.id::text,true);
 BEGIN PERFORM api.move_platform_department(target.id,target.session_epoch+1,child,second_root,root,'越权'); RAISE EXCEPTION '客户可动用平台接口'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM api.edit_platform_department(target.id,target.session_epoch,root,'运营一部',2,'东区','越权',0,'','租户上下文'); RAISE EXCEPTION '客户使用平台编辑'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
DO $$ BEGIN
 IF (SELECT count(*) FROM audit.audit_event WHERE action='iam.department.members.read' AND actor_id='user-bootstrap-admin' AND detail->>'targetTenantId'=(SELECT id::text FROM data.tenants WHERE is_system))<>2 THEN RAISE EXCEPTION '组织名册读取未留痕'; END IF;
 IF (SELECT count(*) FROM audit.audit_event WHERE action='iam.department.root.create' AND actor_id='user-bootstrap-admin' AND detail->>'targetTenantCode'='default')<>2 THEN RAISE EXCEPTION '实际操作者和目标审计不一致'; END IF;
 IF (SELECT count(*) FROM audit.audit_event WHERE action='iam.department.properties.update' AND actor_id='user-bootstrap-admin' AND detail->>'targetTenantCode'='default' AND detail->'before'->>'name'='甲部' AND detail->'after'->>'name'='运营一部')<>1 THEN RAISE EXCEPTION '部门修改审计不符'; END IF;
 IF (SELECT count(*) FROM audit.audit_event WHERE action='iam.department.child.create' AND actor_id='user-bootstrap-admin' AND detail->>'targetTenantCode'='default' AND detail->>'parentId' IS NOT NULL)<>2 THEN RAISE EXCEPTION '子部门归属审计不符'; END IF;
 IF (SELECT count(*) FROM audit.audit_event WHERE action='iam.department.move' AND actor_id='user-bootstrap-admin' AND detail->>'reason'='移交维修组' AND detail->>'targetTenantCode'='default')<>1 THEN RAISE EXCEPTION '未留下移动审计'; END IF;
 BEGIN DELETE FROM data.iam_user_groups WHERE code='ops'; RAISE EXCEPTION '可删除顶级部门'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
ROLLBACK;
