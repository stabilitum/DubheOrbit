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
import { operators, type TriggerRule, type TriggerSummary } from './-model'
function condition(rule: Pick<TriggerSummary, 'operator' | 'threshold' | 'nodataSeconds'>) {
  const label = operators[rule.operator] ?? rule.operator
  return rule.operator === 'nodata'
    ? `${label} ${rule.nodataSeconds} 秒`
    : [label, rule.threshold].filter(Boolean).join(' ')
}
const columns: ColumnDef<DataTableFeatures, TriggerSummary>[] = [
  { accessorKey: 'name', header: '规则名称' },
  {
    id: 'scope',
    header: '监控范围',
    accessorFn: r => `${r.deviceName ?? '本租户所有设备'} / ${r.specificItem ? '指定监控项' : '所有监控项'}`
  },
  { id: 'condition', header: '触发条件', accessorFn: condition },
  { accessorKey: 'level', header: '告警级别' },
  { id: 'status', header: '状态', accessorFn: r => (r.enabled ? '启用' : '停用') }
]
const config = {
  title: '触发规则',
  path: '/snmp/triggers',
  columns,
  Form: RuleForm,
  placeholder: '搜索规则名称',
  deleteDescription: '已生成的告警记录将保留。',
  writeScope: OpTokenScopes.snmpTriggerRuleWrite,
  deleteScope: OpTokenScopes.snmpTriggerRuleDelete,
  searchText: (rule: TriggerSummary) => rule.name,
  fields: (r: TriggerRule) => (
    <>
      <DetailField label="规则名称">{r.name}</DetailField>
      <DetailField label="目标设备">{r.deviceName ?? r.deviceId ?? '本租户所有设备'}</DetailField>
      <DetailField label="监控项">{r.itemId ?? '所有监控项'}</DetailField>
      <DetailField label="触发条件">{condition(r)}</DetailField>
      <DetailField label="告警级别">{r.level}</DetailField>
      <DetailField label="状态">{r.enabled ? '启用' : '停用'}</DetailField>
      <DetailField label="更新时间">{new Date(r.updatedAt).toLocaleString()}</DetailField>
      <DetailField label="备注">{r.description || '—'}</DetailField>
    </>
  )
}
export const Route = createFileRoute('/(main)/(app)/alerts/triggers')({ component: Triggers })
function Triggers() {
  const session = getSessionId()
  const allowed = usePermission().hasPermission(IamPermissions.alertsTriggerRuleView)
  const writable = usePermission().hasPermission(IamPermissions.alertsTriggerRuleManage)
  return session && allowed ? (
    <RuleList key={session} session={session} writable={writable} config={config} />
  ) : (
    <p>无权查看触发规则。</p>
  )
}
