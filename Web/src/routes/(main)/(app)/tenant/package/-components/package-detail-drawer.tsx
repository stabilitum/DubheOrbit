import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { FolderTree } from 'lucide-react'

import { PackageDeleteDialog } from './package-delete-dialog'
import { CopyableText } from '@/components/copyable-text'
import { DetailField, DetailGrid } from '@/components/detail-field'
import { EntityDrawer } from '@/components/entity-drawer'
import { QueryState } from '@/components/query-state'
import { Skeleton } from '@/components/ui/skeleton'
import { FeatureAccessTree } from '@/components/feature-access-tree'
import { CreatePlatformEntryDialog, type EditablePackage } from '@/components/create-platform-entry-dialog'
import { Button } from '@/components/ui/button'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'

function PackageDetailSkeleton() {
  return (
    <div className="flex flex-col gap-6">
      <div className="grid grid-cols-1 gap-x-6 gap-y-4 sm:grid-cols-2">
        {Array.from({ length: 3 }, (_, index) => (
          <div key={index} className="flex flex-col gap-1">
            <Skeleton className="h-3.5 w-14" />
            <Skeleton className="h-5 w-28" />
          </div>
        ))}
      </div>
      <Skeleton className="h-48 w-full" />
    </div>
  )
}

export function PackageDetailDrawer({ packageId, onClose }: { packageId: string; onClose: () => void }) {
  const [editing, setEditing] = useState<EditablePackage | null>(null)
  const [deleting, setDeleting] = useState<EditablePackage | null>(null)
  const session = getSessionId()
  const detail = useQuery({
    queryKey: ['platform', session, 'packages', 'detail', packageId],
    queryFn: ({ signal }) => http.get<EditablePackage>(`/platform/packages/${packageId}`, { signal }),
    enabled: Boolean(session)
  })
  const pkg = detail.data
  if (deleting) return <PackageDeleteDialog pkg={deleting} onCancel={() => setDeleting(null)} onDeleted={onClose} />
  if (editing) return <CreatePlatformEntryDialog kind="packages" editing={editing} close={onClose} />
  return (
    <EntityDrawer open onClose={onClose} title="套餐详情" icon={<FolderTree className="size-4" />} width={40}>
      <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain p-4">
        {detail.isPending ? (
          <PackageDetailSkeleton />
        ) : detail.isError || !pkg ? (
          <QueryState state="error" onRetry={() => void detail.refetch()} />
        ) : (
          <div className="flex flex-col gap-6">
            <section>
              <h3 className="mb-3 text-sm font-medium text-foreground">基础信息</h3>
              <DetailGrid>
                <DetailField label="ID" className="sm:col-span-2">
                  <CopyableText value={String(pkg.id)} />
                </DetailField>
                <DetailField label="名称">{pkg.name}</DetailField>
                <DetailField label="代码">{pkg.code}</DetailField>
              </DetailGrid>
            </section>

            {pkg.code !== 'default' && (
              <div className="flex flex-wrap gap-2">
                <Button variant="outline" onClick={() => setEditing(pkg)}>
                  编辑套餐
                </Button>
                <Button variant="destructive" onClick={() => setDeleting(pkg)}>
                  删除套餐
                </Button>
              </div>
            )}
            <section>
              <h3 className="mb-3 text-sm font-medium text-foreground">已授权功能</h3>
              <div className="max-h-96 overflow-auto overscroll-contain rounded-md border bg-background/50 p-1.5">
                <FeatureAccessTree features={pkg.features} emptyText="该套餐没有已授权的功能" />
              </div>
            </section>
          </div>
        )}
      </div>
    </EntityDrawer>
  )
}
