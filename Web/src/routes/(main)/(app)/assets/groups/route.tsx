import { BatchActions } from '@/components/batch-actions'
import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { createFileRoute } from '@tanstack/react-router'
import { useTable, type ColumnDef, type PaginationState } from '@tanstack/react-table'
import { DataTable } from '@/components/data-table'
import { ListPageCard } from '@/components/list-page-card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { usePermission } from '@/hooks/use-permission'
import { useFullscreenTransition } from '@/hooks/use-fullscreen-transition'
import { listAssetGroups, type AssetGroup } from '@/lib/api/asset-groups'
import { getSessionId } from '@/lib/auth-session'
import { dataTableFeatures, type DataTableFeatures } from '@/lib/data-table-features'
import { IamPermissions } from '@/security/iam-permissions'
import { GroupEditor, type GroupIntent } from './-editor'

export const Route = createFileRoute('/(main)/(app)/assets/groups')({ component: Groups })
function Groups() {
  const session = getSessionId()
  return <GroupList key={session} session={session} />
}
function GroupList({ session }: { session: string | null }) {
  const [search, setSearch] = useState('')
  const [batch, setBatch] = useState(false)
  const [picked, setPicked] = useState<string[]>([])
  const [intent, edit] = useState<GroupIntent | null>(null)
  const [pagination, paginate] = useState<PaginationState>({ pageIndex: 0, pageSize: 10 })
  const fullscreen = useFullscreenTransition()
  const writable = usePermission().hasPermission(IamPermissions.assetsDeviceManage)
  const query = useQuery({ queryKey: ['asset-groups', session], queryFn: ({ signal }) => listAssetGroups(signal) })
  const data = useMemo(() => {
    const keyword = search.trim().toLowerCase()
    return (query.data ?? []).filter(row =>
      [row.name, row.departmentPath, ...row.cidrs].some(value => value.toLowerCase().includes(keyword))
    )
  }, [query.data, search])
  const columns = useMemo<ColumnDef<DataTableFeatures, AssetGroup>[]>(
    () => [
      ...(batch && writable
        ? [
            {
              id: 'select',
              header: () => (
                <input
                  type="checkbox"
                  aria-label="选择本页分组"
                  checked={
                    data.length > 0 &&
                    data
                      .slice(
                        pagination.pageIndex * pagination.pageSize,
                        (pagination.pageIndex + 1) * pagination.pageSize
                      )
                      .every(row => picked.includes(row.groupId))
                  }
                  onChange={e => {
                    const names = data
                      .slice(
                        pagination.pageIndex * pagination.pageSize,
                        (pagination.pageIndex + 1) * pagination.pageSize
                      )
                      .map(row => row.groupId)
                    setPicked(
                      e.target.checked
                        ? [...new Set([...picked, ...names])]
                        : picked.filter(item => !names.includes(item))
                    )
                  }}
                />
              ),
              cell: ({ row }: { row: { original: AssetGroup } }) => (
                <input
                  type="checkbox"
                  aria-label={`选择 ${row.original.name}`}
                  checked={picked.includes(row.original.groupId)}
                  onChange={e =>
                    setPicked(
                      e.target.checked
                        ? [...picked, row.original.groupId]
                        : picked.filter(item => item !== row.original.groupId)
                    )
                  }
                />
              )
            }
          ]
        : []),
      { accessorKey: 'name', header: '分组名称' },
      { accessorKey: 'departmentPath', header: '所属部门' },
      { id: 'nets', header: 'CIDR 网段', cell: ({ row }) => row.original.cidrs.join('、') || '—' },
      { id: 'auto', header: '自动纳入新资产', cell: ({ row }) => (row.original.autoAssign ? '启用' : '关闭') },
      { accessorKey: 'description', header: '备注' },
      {
        id: 'actions',
        header: '操作',
        cell: ({ row }) => (
          <>
            <Button variant="link" onClick={() => edit({ kind: 'inspect', group: row.original })}>
              属性
            </Button>
            {writable && (
              <Button
                variant="link"
                disabled={row.original.isDefault}
                onClick={() => edit({ kind: 'delete', names: [row.original.groupId] })}
              >
                删除
              </Button>
            )}
          </>
        )
      }
    ],
    [writable, batch, data, picked, pagination]
  )
  const table = useTable({
    features: dataTableFeatures,
    data,
    columns,
    getRowId: row => row.groupId,
    state: { pagination },
    onPaginationChange: paginate
  })
  return (
    <ListPageCard
      title="分组管理"
      fullscreen={fullscreen}
      filters={
        <Input
          className="w-64"
          aria-label="搜索分组名称或网段"
          placeholder="搜索分组名称或网段"
          value={search}
          onChange={e => {
            setSearch(e.target.value)
            setPicked([])
            paginate({ ...pagination, pageIndex: 0 })
          }}
        />
      }
      actions={
        writable && (
          <>
            {!batch && (
              <Button size="sm" onClick={() => edit({ kind: 'create' })}>
                新建分组
              </Button>
            )}
            <BatchActions
              active={batch}
              toggle={() => {
                setBatch(!batch)
                setPicked([])
              }}
              canEdit={!!picked.length}
              canDelete={!!picked.length && !query.data?.some(row => row.isDefault && picked.includes(row.groupId))}
              edit={() => edit({ kind: 'bulk', names: picked })}
              remove={() => edit({ kind: 'delete', names: picked })}
            />
          </>
        )
      }
    >
      <DataTable
        table={table}
        isLoading={query.isPending}
        isError={query.isError}
        isShowingPreviousRows={false}
        onRetry={() => void query.refetch()}
      />
      {intent && (
        <GroupEditor
          groups={query.data ?? []}
          intent={intent}
          writable={writable}
          close={() => edit(null)}
          changed={names => {
            setPicked(previous => previous.filter(key => !names.includes(key)))
            void query.refetch()
          }}
        />
      )}
    </ListPageCard>
  )
}
