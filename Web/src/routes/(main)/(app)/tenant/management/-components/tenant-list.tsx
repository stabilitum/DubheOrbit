import { toast } from '@/components/ui/toast'
import { DeviceImport } from '@/components/device-import'
import { RootDepartmentDialog } from './department-root-dialog'
import { useCallback, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { ColumnDef } from '@tanstack/react-table'

import { PlatformDirectory } from '@/components/platform-directory'
import { StatusBadge } from '@/components/status-cell'
import { TenantStatusSheet, type TenantStatusTarget } from '@/components/tenant-status-sheet'
import { TextCell } from '@/components/text-cell'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { http } from '@/lib/http'
import { Button } from '@/components/ui/button'
import { getSessionId } from '@/lib/auth-session'
import type { DataTableFeatures } from '@/lib/data-table-features'

import { TenantDetailDrawer, type TenantDirectoryEntry } from './tenant-detail-drawer'

export function TenantList() {
  const session = getSessionId()
  const [rootTarget, setRootTarget] = useState<{ tenant: TenantDirectoryEntry; session: string } | null>(null)
  const [editing, setEditing] = useState<TenantStatusTarget | null>(null)
  const client = useQueryClient()
  const key = ['platform', session, 'tenant-visit'] as const
  const current = useQuery({
    queryKey: key,
    enabled: Boolean(session),
    queryFn: ({ signal }) =>
      http.get<{ reviewReady: boolean; visit: { visitId: string; tenantCode: string; expiresAt: number } | null }>(
        '/platform/tenant-visit',
        {
          signal,
          silent: true
        }
      ),
    refetchInterval: 15_000
  })
  const leave = useMutation({
    mutationFn: (id: string) => http.del(`/platform/tenant-visit/${id}`, { silent: true }),
    onSettled: () => client.invalidateQueries({ queryKey: key })
  })
  const active = current.data?.visit
  const canRequest = current.isSuccess && current.data.reviewReady && active === null
  const buildColumns = useCallback(
    (offset: number): ColumnDef<DataTableFeatures, TenantDirectoryEntry>[] => [
      { id: 'index', header: '序号', enableHiding: false, cell: ({ row }) => offset + row.index + 1 },
      { accessorKey: 'name', header: '名称', cell: ({ row }) => <TextCell value={row.original.name} /> },
      { accessorKey: 'code', header: '代码' },
      { accessorKey: 'packageName', header: '套餐', cell: ({ row }) => <TextCell value={row.original.packageName} /> },
      {
        accessorKey: 'enabled',
        header: '状态',
        cell: ({ row }) => (
          <StatusBadge
            tone={row.original.enabled ? 'success' : 'neutral'}
            label={row.original.enabled ? '启用' : '停用'}
          />
        )
      },
      {
        id: 'actions',
        header: '操作',
        enableHiding: false,
        cell: ({ row: { original } }) => (
          <div className="flex gap-2">
            <TenantDetailDrawer key={`${session}:${original.code}`} tenant={original} />
            {original.enabled && !original.isSystem && <DeviceImport customer={original.code} />}
            {original.enabled && !original.isSystem && (
              <Button
                variant="outline"
                size="sm"
                disabled={!session}
                onClick={() => {
                  if (session) setEditing({ ...original, epoch: original.sessionEpoch, session, action: 'shadow' })
                }}
              >
                影子登录
              </Button>
            )}
            <Button
              variant="link"
              disabled={!session || !original.enabled}
              onClick={() => {
                if (session) setRootTarget({ tenant: original, session })
              }}
            >
              新增部门
            </Button>
            {(['name', 'code', 'status', 'package', 'visit'] as const).map(action => (
              <Button
                key={action}
                disabled={
                  (original.isSystem && action !== 'code' && action !== 'name') ||
                  (action === 'visit' && (!original.enabled || !canRequest))
                }
                variant="link"
                onClick={() => {
                  if (session) setEditing({ ...original, epoch: original.sessionEpoch, session, action })
                }}
              >
                {action === 'name'
                  ? '修改公司名称'
                  : action === 'code'
                    ? '变更代码'
                    : action === 'visit'
                      ? '平台应急访问'
                      : action === 'package'
                        ? '变更套餐'
                        : original.enabled
                          ? '停用租户'
                          : '启用租户'}
              </Button>
            ))}
          </div>
        )
      }
    ],
    [session, canRequest]
  )
  return (
    <PlatformDirectory
      kind="tenants"
      buildColumns={buildColumns}
      notice={
        current.isError ? (
          <Alert>
            <AlertTitle>无法读取当前临时授权</AlertTitle>
            <Button variant="link" onClick={() => void current.refetch()}>
              重试
            </Button>
          </Alert>
        ) : active ? (
          <Alert>
            <AlertTitle>当前登录的应急访问</AlertTitle>
            <AlertDescription>
              目标租户：{active.tenantCode}；有效至 {new Date(active.expiresAt).toLocaleString()}。
            </AlertDescription>
            <Button variant="outline" disabled={leave.isPending} onClick={() => leave.mutate(active.visitId)}>
              退出应急访问
            </Button>
            {leave.isError && <p role="alert">退出失败，请重新核对授权状态。</p>}
          </Alert>
        ) : current.isSuccess && !current.data.reviewReady ? (
          <Alert>
            <AlertTitle>平台应急访问已关闭</AlertTitle>
            <AlertDescription>需要一名独立的安全复核人。正常的租户管理仍可使用。</AlertDescription>
          </Alert>
        ) : undefined
      }
    >
      {rootTarget && rootTarget.session === session && (
        <RootDepartmentDialog
          tenant={rootTarget.tenant}
          session={rootTarget.session}
          close={() => setRootTarget(null)}
          saved={name => {
            void client.invalidateQueries({
              queryKey: ['platform', session, 'department-tree', rootTarget.tenant.code]
            })
            toast.add({ title: `已在 ${rootTarget.tenant.name} 创建顶级部门「${name}」`, type: 'success' })
            setRootTarget(null)
          }}
        />
      )}
      {editing && editing.session === session && <TenantStatusSheet tenant={editing} close={() => setEditing(null)} />}
    </PlatformDirectory>
  )
}
