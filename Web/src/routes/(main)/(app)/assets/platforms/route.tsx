import { DetailField, DetailGrid } from '@/components/detail-field'
import { PlatformEditor } from './-platform-editor'
import { PlatformBatch } from './-platform-batch'
import { BatchActions } from '@/components/batch-actions'
import { usePermission } from '@/hooks/use-permission'
import { IamPermissions } from '@/security/iam-permissions'
import type { PlatformAction } from '@/lib/api/platforms'
import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { createFileRoute } from '@tanstack/react-router'
import { useTable, type ColumnDef, type PaginationState } from '@tanstack/react-table'
import { DataTable } from '@/components/data-table'
import { ListPageCard } from '@/components/list-page-card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from '@/components/ui/sheet'
import { useFullscreenTransition } from '@/hooks/use-fullscreen-transition'
import { listPlatforms, type PlatformPreset } from '@/lib/api/platforms'
import { getSessionId } from '@/lib/auth-session'
import { dataTableFeatures, type DataTableFeatures } from '@/lib/data-table-features'

export const Route = createFileRoute('/(main)/(app)/assets/platforms')({ component: Platforms })

function Platforms() {
  const session = getSessionId()
  return <PlatformList key={session} session={session} />
}

function PlatformList({ session }: { session: string | null }) {
  const fullscreen = useFullscreenTransition()
  const [search, setSearch] = useState('')
  const writable = usePermission().hasPermission(IamPermissions.assetsDeviceManage)
  const [batch, setBatch] = useState(false)
  const [picked, pick] = useState<string[]>([])
  const [action, setAction] = useState<PlatformAction | null>(null)
  const [edit, setEdit] = useState<PlatformPreset | 'new' | null>(null)
  const [name, inspect] = useState<string | null>(null)
  const [pagination, paginate] = useState<PaginationState>({ pageIndex: 0, pageSize: 10 })
  const query = useQuery({ queryKey: ['device-platforms', session], queryFn: ({ signal }) => listPlatforms(signal) })
  const selected = query.isSuccess ? query.data.find(row => row.name === name) : undefined
  const data = useMemo(() => {
    const keyword = search.trim().toLowerCase()
    return (query.data ?? []).filter(({ name, defaults }) =>
      [name, defaults.systemType, ...(defaults.layout?.methods ?? []).map(method => method.protocol)].some(value =>
        value?.toLowerCase().includes(keyword)
      )
    )
  }, [query.data, search])
  const pageNames = useMemo(
    () =>
      data
        .slice(pagination.pageIndex * pagination.pageSize, (pagination.pageIndex + 1) * pagination.pageSize)
        .map(row => row.name),
    [data, pagination]
  )
  const columns = useMemo<ColumnDef<DataTableFeatures, PlatformPreset>[]>(
    () => [
      ...(batch && writable
        ? [
            {
              id: 'select',
              header: () => (
                <input
                  type="checkbox"
                  aria-label="选择本页选型"
                  checked={pageNames.length > 0 && pageNames.every(key => picked.includes(key))}
                  onChange={e =>
                    pick(
                      e.target.checked
                        ? [...new Set([...picked, ...pageNames])]
                        : picked.filter(key => !pageNames.includes(key))
                    )
                  }
                />
              ),
              cell: ({ row }: { row: { original: PlatformPreset } }) => (
                <input
                  type="checkbox"
                  aria-label={`选择 ${row.original.name}`}
                  checked={picked.includes(row.original.name)}
                  onChange={e =>
                    pick(
                      e.target.checked
                        ? [...picked, row.original.name]
                        : picked.filter(key => key !== row.original.name)
                    )
                  }
                />
              )
            }
          ]
        : []),
      { accessorKey: 'name', header: '连接选型' },
      { id: 'system', header: '系统', accessorFn: row => row.defaults.systemType || '—' },
      { id: 'protocol', header: '首选协议', accessorFn: row => row.defaults.protocol?.toUpperCase() || '—' },
      { id: 'group', header: '默认分组', accessorFn: row => row.defaults.groupName || '—' },
      {
        id: 'actions',
        header: '操作',
        cell: ({ row }) => (
          <Button variant="link" onClick={() => inspect(row.original.name)}>
            属性
          </Button>
        )
      }
    ],
    [batch, writable, pageNames, picked]
  )
  const table = useTable({
    features: dataTableFeatures,
    data,
    columns,
    getRowId: row => row.name,
    state: { pagination },
    onPaginationChange: paginate
  })
  return (
    <ListPageCard
      title="平台管理"
      fullscreen={fullscreen}
      actions={
        writable && (
          <div className="flex gap-2">
            {!batch && <Button onClick={() => setEdit('new')}>新增连接选型</Button>}
            <BatchActions
              active={batch}
              toggle={() => {
                setBatch(!batch)
                pick([])
              }}
              edit={() => setAction('describe')}
              remove={() => setAction('delete')}
              canEdit={picked.length > 0 && picked.length <= 100}
              canDelete={
                picked.length > 0 && picked.length <= 100 && !picked.some(key => key === 'Windows' || key === 'Linux')
              }
            />
          </div>
        )
      }
      filters={
        <Input
          aria-label="搜索选型、系统或协议"
          className="w-64"
          placeholder="搜索选型、系统或协议"
          value={search}
          onChange={e => {
            pick([])
            setSearch(e.target.value)
            paginate({ ...pagination, pageIndex: 0 })
          }}
        />
      }
    >
      <DataTable
        table={table}
        isLoading={query.isPending}
        isError={query.isError}
        isShowingPreviousRows={false}
        onRetry={() => void query.refetch()}
      />
      {batch && picked.length > 100 && <p role="alert">一次最多操作 100 个选型，请减少选择。</p>}
      {action && writable && (
        <PlatformBatch
          action={action}
          names={picked}
          session={session}
          close={() => setAction(null)}
          saved={() => {
            setAction(null)
            pick([])
            paginate({ ...pagination, pageIndex: 0 })
            void query.refetch()
          }}
        />
      )}
      {edit && writable && (
        <PlatformEditor
          session={session}
          preset={edit === 'new' ? undefined : edit}
          close={() => setEdit(null)}
          saved={() => {
            setEdit(null)
            void query.refetch()
          }}
        />
      )}
      <Sheet
        open={!!selected}
        onOpenChange={open => {
          if (!open) inspect(null)
        }}
      >
        <SheetContent>
          <SheetHeader>
            <SheetTitle>{selected?.name}</SheetTitle>
            <SheetDescription>本租户的设备连接选型</SheetDescription>
          </SheetHeader>
          {selected && (
            <div className="space-y-4 px-4">
              {writable && (
                <Button
                  onClick={() => {
                    inspect(null)
                    setEdit(selected)
                  }}
                >
                  编辑连接选型
                </Button>
              )}
              <DetailGrid>
                <DetailField label="系统类型">{selected.defaults.systemType || '—'}</DetailField>
                <DetailField label="首选协议">{selected.defaults.protocol?.toUpperCase() || '—'}</DetailField>
                <DetailField label="SNMP 预设">
                  {selected.defaults.monitoring
                    ? `${selected.defaults.monitoring.enabled ? '启用' : '停用'} · ${String(selected.defaults.monitoring.version)}:${String(selected.defaults.monitoring.port)}`
                    : '未配置'}
                </DetailField>
                <DetailField label="默认分组">{selected.defaults.groupName || '—'}</DetailField>
                <DetailField label="连接方式及端口">
                  <ul aria-label="连接方式">
                    {selected.defaults.layout?.methods.map(({ protocol, port }) => (
                      <li key={protocol}>
                        {protocol.toUpperCase()} · {port}
                      </li>
                    ))}
                  </ul>
                </DetailField>
                <DetailField label="账户模板">{selected.defaults.layout?.accounts.length ?? 0} 个</DetailField>
                <DetailField label="备注">{selected.defaults.description || '—'}</DetailField>
              </DetailGrid>
            </div>
          )}
        </SheetContent>
      </Sheet>
    </ListPageCard>
  )
}
