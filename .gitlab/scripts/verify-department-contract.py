#!/usr/bin/env python3
"""Validate the department management page and its optional department user API contract."""

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
APP = ROOT / 'Web/src/routes/(main)/(app)'
DEPT = APP / 'system/dept/-components'


def source(path):
    return path.read_text(encoding='utf-8') if path.is_file() else ''


PAGE = source(DEPT / 'dept-list.tsx')
WORKBENCH = source(DEPT / 'department-workbench.tsx')
MEMBERS = source(DEPT / 'dept-members.tsx')
API = source(ROOT / 'Web/src/lib/api/dept.ts')
MODULE = (ROOT / "RDaemon/src/modules/iam.rs").read_text(encoding="utf-8")
DOMAIN = (ROOT / "RDaemon/src/domain/iam.rs").read_text(encoding="utf-8")
REPOSITORY = (ROOT / "RDaemon/src/repository/iam.rs").read_text(encoding="utf-8")
SERVICE = (ROOT / "RDaemon/src/service/iam.rs").read_text(encoding="utf-8")
IAM_MIGRATION = (ROOT / "scripts/sql/20261101_iam_user_groups_contract.postgres.sql").read_text(encoding="utf-8")
SEED = (ROOT / "scripts/sql/seed.postgres.sql").read_text(encoding="utf-8")
ROLE_PAGE = source(APP / 'system/role/-components/role-list.tsx')
USER_PAGE = source(APP / 'system/user/-components/user-list.tsx')
errors = []


def require(condition, message):
    if not condition:
        errors.append(message)


require(all(component in PAGE for component in ('<DepartmentWorkbench', '<DepartmentTree', '<DepartmentDetail')) and
        all(label in WORKBENCH for label in ('role="tree" aria-label="部门树"', 'aria-label="当前部门"')),
        '部门树和当前部门必须是页面内联区域')
require(all(label in WORKBENCH for label in ('部门ID', '创建人', '超级管理员', '创建时间', '描述', '用户列表', '请选择项目')), '部门属性、用户列表或空态未完整接入')
require(all(key not in PAGE for key in ('隐藏根用户组', 'detail.data.path', 'System Administrators')), '部门页面不应展示内部路径或按名称识别内置组')
require('dept.editable &&' in PAGE and 'dept.deletable &&' in PAGE, '部门操作必须受服务端属性权限保护')
require('editable: !self.system_builtin' in DOMAIN and 'deletable: !self.system_builtin' in DOMAIN, '内置部门由后端强制只读')
require('<DeptMembers key={dept.id} id={dept.id}' in PAGE and 'dept.canReadMembers ?' in PAGE and 'getDeptMembers(' in MEMBERS and
        '/usage/user-groups/${encodeURIComponent(id)}/members' in API and 'Query<MemberQuery>' in MODULE,
        '下属用户必须从当前部门的服务端成员接口分页加载')
require(all(key in MEMBERS for key in ('搜索用户名','筛选用户状态',"['department-members', session, platformTenant ?? null, id, keyword, status, pageIndex, pageSize]",'showPreviousRows: false','gap-4')),
        '成员筛选、身份分区或操作栏间距缺失')
require('find_department_in_transaction' in REPOSITORY and 'find_department_in_transaction' in SERVICE, '部门写入必须同事务读回')
require('ADD COLUMN IF NOT EXISTS system_builtin' in IAM_MIGRATION and 'ADD COLUMN IF NOT EXISTS editable' in IAM_MIGRATION, '缺少内置部门保护字段迁移')
require(all(f'!current.systemBuiltin && current.{flag}' in ROLE_PAGE for flag in ('editable', 'deletable')), '角色修改与删除必须受内置标志和服务端权限保护')
require('system_builtin = EXCLUDED.system_builtin' in SEED and 'editable = EXCLUDED.editable' in SEED, '缺少内置角色 seed 保护')
# 未接入工作流继续阻止发布；忽略框架中未被业务页面引用的演示组件。
require('UserEditorFields' in USER_PAGE and 'UserEditorFields' in MEMBERS, '用户列表和部门成员页必须共用新增/编辑用户字段')
fields = source(ROOT / 'Web/src/components/user-editor-fields.tsx')
creation = source(ROOT / 'RDaemon/src/modules/iam/user_creation.rs')
user_api = source(ROOT / 'Web/src/lib/api/user-directory.ts')
require('<TreeSelect' in fields and '<UserRoleSelect' in fields and 'disabled={!groupId' in fields,
        '新增用户须使用部门树与角色多选，未选部门时禁用角色')
require('ResourceTree' not in fields and 'resourceIds' not in fields + user_api
        and "type ChoiceKind = 'group' | 'role'" in user_api, '新增用户仅选择部门与角色，资源授权由资产管理处理')
require('deny_unknown_fields)]\npub(super) struct Create' in creation and 'role_ids: Vec<String>' in creation
        and 'resource_ids' not in creation and 'Kind::Resource' not in creation, '创建账号接口应拒绝资源字段及资源候选查询')
require('h-9 px-2' in source(ROOT / 'Web/src/components/ui/table.tsx'), '共享表头应保持 36px 高度')
for name, path in {
    '设备':'assets/devices/route', '节点':'system/nodes/route', '凭据':'assets/credentials/route',
    '实时告警':'alerts/live/route', '动作规则':'alerts/actions/route', '触发规则':'alerts/triggers/route', '告警记录':'alerts/records/route',
    '用户':'system/user/-components/user-list', '角色':'system/role/-components/role-list', '脚本':'scripts/route',
    '审计日志':'system/audit-log/route', '录像回放':'system/audit-log/-recordings',
}.items():
    view = source(APP / (path + '.tsx'))
    if path in ('alerts/actions/route', 'alerts/triggers/route'):
        require("import { RuleList } from '../-rule-list'" in view and '<RuleList ' in view,
                f'{name}：路由必须渲染共同的规则列表')
        view = source(APP / 'alerts/-rule-list.tsx')
    require('<DataTable' in view and ('<TableToolbar' in view or ('<ListPageCard' in view and 'filters=' in view)),
            f'{name}：尚未接入共享表格与操作栏（{path}）')
if errors:
    raise SystemExit('业务等价门禁未通过：\n' + '\n'.join(' - ' + message for message in errors))
print('部门、角色和共享表格合同通过')
