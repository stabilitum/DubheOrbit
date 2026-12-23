import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { createFileRoute } from '@tanstack/react-router'
import { useTable, type ColumnDef, type ColumnVisibilityState, type PaginationState } from '@tanstack/react-table'
import { BatchActions } from '@/components/batch-actions'
import { DataTable } from '@/components/data-table'
import { ListPageCard } from '@/components/list-page-card'
import { TableToolbar } from '@/components/table-toolbar'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useFullscreenTransition } from '@/hooks/use-fullscreen-transition'
import { usePageClamp } from '@/hooks/use-page-clamp'
import { getSessionId } from '@/lib/auth-session'
import { listNodes, nodeTypes, type PlatformNode } from '@/lib/api/platform-nodes'
import { dataTableFeatures, type DataTableFeatures } from '@/lib/data-table-features'
import { NodeChanges } from './-changes'
import { NodeEditor } from './-editor'

export const Route = createFileRoute('/(main)/(app)/system/nodes')({ component: Nodes })
const statusNames: Record<string, string> = { online: '在线', offline: '离线', unknown: '未知' }
const percent = (n: number) => (n < 0 ? '--' : `${n}%`)
function Nodes() {
  const session = getSessionId()
  const fullscreen = useFullscreenTransition()
  const query = useQuery({
    queryKey: ['platform-nodes', session],
    enabled: !!session,
    queryFn: ({ signal }) => listNodes(signal)
  })
  const [columnVisibility, setColumnVisibility] = useState<ColumnVisibilityState>({})
  const [keyword, filter] = useState('')
  const [batch, setBatch] = useState(false)
  const [picked, pick] = useState<string[]>([])
  const [editor, edit] = useState<PlatformNode | 'new' | null>(null)
  const [action, act] = useState<{ kind: 'delete' | 'update'; targets: PlatformNode[] } | null>(null)
  const [pagination, paginate] = useState<PaginationState>({ pageIndex: 0, pageSize: 10 })
  const data = useMemo(
    () =>
      (query.isSuccess ? query.data : []).filter(n =>
        [n.name, n.host, n.location, nodeTypes[n.type]].some(value =>
          value?.toLowerCase().includes(keyword.trim().toLowerCase())
        )
      ),
    [query.isSuccess, query.data, keyword]
  )
  usePageClamp(query.isSuccess ? data.length : undefined, pagination, paginate)
  const selected = data.filter(n => picked.includes(n.id))
  const columns = useMemo(
    (): ColumnDef<DataTableFeatures, PlatformNode>[] => [
      ...(batch
        ? [
            {
              id: 'select',
              header: () => {
                const page = data
                  .slice(pagination.pageIndex * pagination.pageSize, (pagination.pageIndex + 1) * pagination.pageSize)
                  .map(n => n.id)
                return (
                  <input
                    type="checkbox"
                    aria-label="选择本页节点"
                    checked={!!page.length && page.every(id => picked.includes(id))}
                    onChange={e =>
                      pick(
                        e.target.checked ? [...new Set([...picked, ...page])] : picked.filter(id => !page.includes(id))
                      )
                    }
                  />
                )
              },
              cell: ({ row }: { row: { original: PlatformNode } }) => (
                <input
                  type="checkbox"
                  aria-label={`选择 ${row.original.name}`}
                  checked={picked.includes(row.original.id)}
                  onChange={e =>
                    pick(e.target.checked ? [...picked, row.original.id] : picked.filter(id => id !== row.original.id))
                  }
                />
              )
            }
          ]
        : []),
      { accessorKey: 'name', header: '节点名称' },
      { accessorKey: 'type', header: '类型', cell: ({ row }) => nodeTypes[row.original.type] },
      { accessorKey: 'host', header: '地址' },
      { accessorKey: 'port', header: '端口' },
      { accessorKey: 'location', header: '位置' },
      {
        accessorKey: 'status',
        header: '状态',
        cell: ({ row }) => statusNames[row.original.status] ?? row.original.status
      },
      { accessorKey: 'cpuUsage', header: 'CPU', cell: ({ row }) => percent(row.original.cpuUsage) },
      { accessorKey: 'memUsage', header: '内存', cell: ({ row }) => percent(row.original.memUsage) },
      {
        accessorKey: 'uptime',
        header: '在线时长',
        cell: ({ row }) =>
          row.original.uptime < 0
            ? '--'
            : `${Math.floor(row.original.uptime / 3600)} 小时 ${Math.floor((row.original.uptime % 3600) / 60)} 分钟`
      },
      {
        accessorKey: 'lastHeartbeat',
        header: '最后心跳',
        cell: ({ row }) =>
          /^\d+$/.test(row.original.lastHeartbeat)
            ? new Date(Number(row.original.lastHeartbeat)).toLocaleString()
            : '--'
      },
      {
        id: 'actions',
        header: '操作',
        cell: ({ row }) => (
          <>
            <Button variant="link" onClick={() => edit(row.original)}>
              属性
            </Button>
            <Button
              variant="link"
              disabled={row.original.id === 'node-local'}
              onClick={() => act({ kind: 'delete', targets: [row.original] })}
            >
              删除
            </Button>
          </>
        )
      }
    ],
    [batch, picked, data, pagination]
  )
  const table = useTable({
    features: dataTableFeatures,
    data,
    columns,
    getRowId: r => r.id,
    state: { columnVisibility, pagination },
    onColumnVisibilityChange: setColumnVisibility,
    onPaginationChange: paginate
  })
  const refresh = () => {
    void query.refetch()
  }
  return (
    <ListPageCard
      title="节点管理"
      description="管理平台节点；设备分配在租户内单独授权。"
      fullscreen={fullscreen}
      filters={
        <Input
          className="w-64"
          aria-label="搜索节点"
          placeholder="搜索名称、地址、类型或位置"
          value={keyword}
          onChange={e => {
            filter(e.target.value)
            pick([])
            paginate({ ...pagination, pageIndex: 0 })
          }}
        />
      }
      actions={
        <TableToolbar
          table={table}
          isRefreshing={query.isFetching}
          isFullscreen={fullscreen.isFullscreen}
          onRefresh={refresh}
          onResetColumns={() => setColumnVisibility({})}
          onToggleFullscreen={fullscreen.toggleFullscreen}
          actions={
            <>
              {!batch && <Button onClick={() => edit('new')}>新增节点</Button>}
              <BatchActions
                active={batch}
                toggle={() => {
                  setBatch(!batch)
                  pick([])
                }}
                canEdit={!!selected.length}
                canDelete={!!selected.length && !selected.some(n => n.id === 'node-local')}
                edit={() => act({ kind: 'update', targets: selected })}
                remove={() => act({ kind: 'delete', targets: selected })}
              />
            </>
          }
        />
      }
    >
      <DataTable
        table={table}
        isLoading={query.isPending}
        isError={query.isError}
        isShowingPreviousRows={false}
        onRetry={refresh}
      />
      {editor && query.isSuccess && (
        <NodeEditor
          node={editor === 'new' ? undefined : editor}
          nodes={query.data}
          session={session}
          close={() => edit(null)}
          saved={() => {
            edit(null)
            refresh()
          }}
        />
      )}
      {action && (
        <NodeChanges
          {...action}
          session={session}
          close={() => {
            act(null)
            pick([])
          }}
          refresh={refresh}
        />
      )}
    </ListPageCard>
  )
}
