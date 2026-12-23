import { DetailField, DetailGrid } from '@/components/detail-field'
import type { DeptResp } from '@/lib/api/dept'

export function DepartmentSummary({ department }: { department: DeptResp }) {
  return (
    <DetailGrid>
      <DetailField label="部门名称">{department.name}</DetailField>
      <DetailField label="部门编码">{department.code}</DetailField>
      <DetailField label="部门状态">{department.status === 1 ? '启用' : '停用'}</DetailField>
      <DetailField label="备注">{department.description || '—'}</DetailField>
    </DetailGrid>
  )
}
