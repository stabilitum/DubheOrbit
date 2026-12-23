import { LoadingState } from '@/components/loading-state'
import { CrossTenantTransfers } from '@/components/cross-tenant-transfers'
import { CustomerAssignment } from './customer-assignment'
import { DepartmentSummary } from '@/components/department-summary'
import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { QueryState } from '@/components/query-state'
import { Tree, buildTreeIndex } from '@/components/ui/tree'
import { platformDepartmentQuery } from '@/lib/api/dept'
import { getSessionId } from '@/lib/auth-session'
import { toDeptNodeData } from '@/lib/dept-tree'
import { Building2, Eye } from 'lucide-react'

import { CopyableText } from '@/components/copyable-text'
import { DetailField, DetailGrid } from '@/components/detail-field'
import { EntityDrawer } from '@/components/entity-drawer'
import type { PlatformEntry } from '@/components/platform-directory'
import { StatusBadge } from '@/components/status-cell'
import { Button } from '@/components/ui/button'

export type TenantDirectoryEntry = Pick<PlatformEntry, 'code' | 'name'> & {
  isSystem: boolean
  enabled: boolean
  sessionEpoch: string
  packageId: string
  packageName: string
}

/** 详情取自平台目录当前行；切换身份或移除该行时，抽屉同步卸载。 */
export function TenantDetailDrawer({ tenant }: { tenant: TenantDirectoryEntry }) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button variant="ghost" size="icon-sm" aria-label="租户详情" disabled={open} onClick={() => setOpen(true)}>
        <Eye />
      </Button>
      {open && (
        <EntityDrawer
          open
          onClose={() => setOpen(false)}
          title="租户详情"
          icon={<Building2 className="size-4" />}
          width={36}
        >
          <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain p-4">
            <DetailGrid>
              <DetailField label="租户类型">{tenant.isSystem ? '系统租户' : '客户租户'}</DetailField>
              <DetailField label="租户名称">{tenant.name}</DetailField>
              <DetailField label="租户代码">
                <CopyableText value={tenant.code} label="复制租户代码" />
              </DetailField>
              <DetailField label="状态">
                <StatusBadge tone={tenant.enabled ? 'success' : 'neutral'} label={tenant.enabled ? '启用' : '停用'} />
              </DetailField>
              <DetailField label="绑定套餐">{tenant.packageName}</DetailField>
            </DetailGrid>
            {!tenant.isSystem && <CustomerAssignment key={getSessionId() + tenant.code} tenant={tenant} />}
            {!tenant.isSystem && tenant.enabled && <CrossTenantTransfers source={tenant.code} />}
            <PlatformDepartmentTree key={tenant.code} tenant={tenant} />
          </div>
        </EntityDrawer>
      )}
    </>
  )
}

function PlatformDepartmentTree({ tenant }: { tenant: TenantDirectoryEntry }) {
  const session = getSessionId()
  const [selected, select] = useState<string | null>(null)
  const query = useQuery({
    ...platformDepartmentQuery(session, tenant.code),
    enabled: Boolean(session)
  })
  const tree = useMemo(() => toDeptNodeData(query.data ?? []), [query.data])
  const index = useMemo(() => buildTreeIndex(tree, { cascade: false }), [tree])
  const department = selected ? index.nodeMap.get(selected)?.data : undefined
  return (
    <section className="mt-5 space-y-3" aria-label="部门目录">
      <h3 className="font-medium">部门目录</h3>
      {query.isError ? (
        <QueryState state="error" onRetry={() => void query.refetch()} />
      ) : query.isPending ? (
        <LoadingState label="正在读取部门…" />
      ) : (
        <>
          <div className="overflow-x-auto">
            <Tree data={tree} index={index} selectedKey={selected} onSelect={select} emptyText="暂无部门" />
          </div>
          {department && <DepartmentSummary department={department} />}
        </>
      )}
    </section>
  )
}
