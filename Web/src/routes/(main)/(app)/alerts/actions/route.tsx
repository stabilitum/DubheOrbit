import { createFileRoute } from '@tanstack/react-router'
import { DetailField } from '@/components/detail-field'
import { getSessionId } from '@/lib/auth-session'
import { usePermission } from '@/hooks/use-permission'
import { IamPermissions } from '@/security/iam-permissions'
import { OpTokenScopes } from '@/security/op-token-scopes'
import { RuleList } from '../-rule-list'
import type { ColumnDef } from '@tanstack/react-table'
import type { DataTableFeatures } from '@/lib/data-table-features'
import { RuleForm } from './-form'
export interface ActionRule {
  id: string
  name: string
  ruleText: string
  enabled: boolean
  priority: number
  description?: string
  createdAt: number
  updatedAt: number
}
const columns: ColumnDef<DataTableFeatures, ActionRule>[] = [
  { accessorKey: 'name', header: '规则名称' },
  { accessorKey: 'priority', header: '优先级' },
  { id: 'status', header: '状态', accessorFn: r => (r.enabled ? '启用' : '停用') },
  { id: 'updated', header: '更新时间', accessorFn: r => new Date(r.updatedAt).toLocaleString() }
]
const config = {
  title: '动作规则',
  path: '/snmp/action-rules',
  columns,
  Form: RuleForm,
  placeholder: '搜索规则名称或内容',
  deleteDescription: '待投递的动作将在认领时重新检查规则。',
  writeScope: OpTokenScopes.snmpActionRuleWrite,
  deleteScope: OpTokenScopes.snmpActionRuleDelete,
  searchText: (rule: ActionRule) => `${rule.name} ${rule.ruleText}`,
  fields: (rule: ActionRule) => (
    <>
      <DetailField label="规则名称">{rule.name}</DetailField>
      <DetailField label="状态">{rule.enabled ? '启用' : '停用'}</DetailField>
      <DetailField label="优先级">{rule.priority}</DetailField>
      <DetailField label="规则 ID">{rule.id}</DetailField>
      <DetailField label="创建时间">{new Date(rule.createdAt).toLocaleString()}</DetailField>
      <DetailField label="更新时间">{new Date(rule.updatedAt).toLocaleString()}</DetailField>
      <DetailField label="说明" className="sm:col-span-2">
        {rule.description || '—'}
      </DetailField>
      <DetailField label="规则内容" className="sm:col-span-2">
        <pre className="break-all whitespace-pre-wrap">{rule.ruleText}</pre>
      </DetailField>
    </>
  )
}
export const Route = createFileRoute('/(main)/(app)/alerts/actions')({ component: Actions })
function Actions() {
  const session = getSessionId()
  const allowed = usePermission().hasPermission(IamPermissions.alertsActionRuleView)
  const writable = usePermission().hasPermission(IamPermissions.alertsActionRuleManage)
  return session && allowed ? (
    <RuleList key={session} session={session} writable={writable} config={config} />
  ) : (
    <p>无权查看动作规则。</p>
  )
}
