import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Copy, HardDrive } from 'lucide-react'
import { ListPageCard } from '@/components/list-page-card'
import { TableSearch } from '@/components/table-search'
import { Button } from '@/components/ui/button'
import { useFullscreenTransition } from '@/hooks/use-fullscreen-transition'
import { getStorageConfiguration, type StorageTarget, type StoragePolicy } from '@/lib/api/platform-storage'
import { StorageToolbar } from './toolbar'
import { StorageGroupPanel } from './group-panel'
import type { StorageColumn } from './columns'
import { StorageEditor, type StorageSelection } from './form-drawer'

export function ConfigStorage({ session }: { session: string | null }) {
  const fullscreen = useFullscreenTransition()
  const [keyword, setKeyword] = useState('')
  const [selection, select] = useState<StorageSelection | null>(null)
  const config = useQuery({
    queryKey: ['platform-storage', session],
    enabled: !!session,
    queryFn: ({ signal }) => getStorageConfiguration(signal)
  })
  const matches = (...fields: (string | null)[]) =>
    fields.some(value => value?.toLowerCase().includes(keyword.toLowerCase()))
  const targetColumns: StorageColumn<StorageTarget>[] = [
    { id: 'name', header: '标识', width: 'w-52', cell: row => row.name },
    { id: 'kind', header: '类型', width: 'w-32', cell: row => row.kind },
    {
      id: 'endpoint',
      header: '端点',
      width: 'w-64',
      cell: row => (
        <span className="block truncate" title={row.endpoint ?? undefined}>
          {row.endpoint ?? '本机'}
        </span>
      )
    },
    {
      id: 'path',
      header: '目录 / 存储库',
      width: 'w-48',
      cell: row => (
        <span className="block truncate" title={row.basePath}>
          {row.basePath}
        </span>
      )
    },
    { id: 'enabled', header: '状态', width: 'w-24', cell: row => (row.enabled ? '启用' : '停用') },
    {
      id: 'credential',
      header: '执行器凭据',
      width: 'w-32',
      cell: row => (row.credentialConfigured ? '已配置' : '无')
    },
    {
      id: 'actions',
      header: '操作',
      width: 'w-24',
      cell: row => (
        <Button variant="ghost" onClick={() => select({ kind: 'target', row })}>
          属性
        </Button>
      )
    }
  ]
  const policyColumns: StorageColumn<StoragePolicy>[] = [
    { id: 'name', header: '标识', width: 'w-52', cell: row => row.name },
    { id: 'namespace', header: '资源类别', width: 'w-44', cell: row => row.namespace },
    {
      id: 'targets',
      header: '副本目标',
      width: 'w-64',
      cell: row => <span className="break-all whitespace-normal">{row.targets.map(t => t.targetName).join('、')}</span>
    },
    {
      id: 'retention',
      header: '保留时间',
      width: 'w-32',
      cell: row => (row.retentionDays === null ? '长期' : `${row.retentionDays} 天`)
    },
    {
      id: 'actions',
      header: '操作',
      width: 'w-24',
      cell: row => (
        <Button variant="ghost" onClick={() => select({ kind: 'policy', row })}>
          属性
        </Button>
      )
    }
  ]
  return (
    <ListPageCard
      title="存储策略"
      description="维护平台存储目标，以及各资源类别的副本和保留时间。"
      fullscreen={fullscreen}
      filters={<TableSearch onSearch={setKeyword} placeholder="搜索标识、类型、端点或资源类别" clearable />}
      actions={
        <StorageToolbar
          canCreate={config.isSuccess}
          isRefreshing={config.isFetching}
          isFullscreen={fullscreen.isFullscreen}
          onCreate={kind => select({ kind })}
          onRefresh={() => void config.refetch()}
          onToggleFullscreen={fullscreen.toggleFullscreen}
        />
      }
    >
      {config.isError ? (
        <p role="alert" className="px-5 pb-4 text-destructive">
          {config.error.message}
        </p>
      ) : (
        <>
          <StorageGroupPanel
            title="存储目标"
            icon={<HardDrive />}
            minWidth="min-w-[1060px]"
            items={(config.data?.targets ?? []).filter(t => matches(t.name, t.kind, t.endpoint, t.basePath))}
            columns={targetColumns}
            isLoading={config.isPending}
          />
          <StorageGroupPanel
            title="副本策略"
            icon={<Copy />}
            minWidth="min-w-[840px]"
            items={(config.data?.policies ?? []).filter(p =>
              matches(p.name, p.namespace, ...p.targets.map(t => t.targetName))
            )}
            columns={policyColumns}
            isLoading={config.isPending}
          />
        </>
      )}
      {selection && config.data && (
        <StorageEditor session={session} config={config.data} selection={selection} close={() => select(null)} />
      )}
    </ListPageCard>
  )
}
