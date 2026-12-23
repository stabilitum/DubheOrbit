import { useMemo, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute, Link } from '@tanstack/react-router'
import { useTable, type ColumnDef, type PaginationState } from '@tanstack/react-table'
import { BatchActions } from '@/components/batch-actions'
import { DataTable } from '@/components/data-table'
import { BatchStatusDrawer, type BatchChange } from '@/components/batch-status-drawer'
import { ListPageCard } from '@/components/list-page-card'
import { Button } from '@/components/ui/button'
import { batchSelectionColumn } from '@/components/batch-selection-column'
import { TableSearch } from '@/components/table-search'
import { FilterSelect } from '@/components/filter-select'
import { useFullscreenTransition } from '@/hooks/use-fullscreen-transition'
import { usePageClamp } from '@/hooks/use-page-clamp'
import { usePermission } from '@/hooks/use-permission'
import { deleteScript, listScripts, saveScript, type ScriptRow } from '@/lib/api/scripts'
import { getSessionId } from '@/lib/auth-session'
import { dataTableFeatures, type DataTableFeatures } from '@/lib/data-table-features'
import { IamPermissions } from '@/security/iam-permissions'
import { ScriptEditor } from './-editor'
import { language } from './-model'

export const Route = createFileRoute('/(main)/(app)/scripts')({ component: Scripts })
function Scripts() {
  const session = getSessionId()
  const perms = usePermission()
  return session && perms.hasPermission(IamPermissions.idclScriptsView) ? (
    <List key={session} session={session} writable={perms.hasPermission(IamPermissions.idclScriptsManage)} />
  ) : (
    <p>无权查看脚本。</p>
  )
}
type Change = BatchChange<ScriptRow>
function List({ session, writable }: { session: string; writable: boolean }) {
  const cache = useQueryClient()
  const fullscreen = useFullscreenTransition()
  const query = useQuery({ queryKey: ['scripts', session], queryFn: ({ signal }) => listScripts(signal) })
  const [keyword, search] = useState('')
  const [lang, setLang] = useState('')
  const [status, setStatus] = useState('')
  const [batch, setBatch] = useState(false)
  const [picked, pick] = useState<string[]>([])
  const [editor, edit] = useState<{ id?: string } | null>(null)
  const [action, act] = useState<Change | null>(null)
  const [pagination, paginate] = useState<PaginationState>({ pageIndex: 0, pageSize: 10 })
  const data = useMemo(
    () =>
      (query.data ?? []).filter(
        r =>
          r.name.toLowerCase().includes(keyword.trim().toLowerCase()) &&
          (!lang || language(r.sourceText) === lang) &&
          (!status || r.enabled === (status === 'enabled'))
      ),
    [query.data, keyword, lang, status]
  )
  usePageClamp(query.isSuccess ? data.length : undefined, pagination, paginate)
  const columns = useMemo<ColumnDef<DataTableFeatures, ScriptRow>[]>(
    () => [
      ...(batch && writable ? [batchSelectionColumn('脚本', data, pagination, picked, pick)] : []),
      { accessorKey: 'name', header: '脚本名称' },
      { id: 'language', header: '语言', accessorFn: r => language(r.sourceText) },
      { id: 'enabled', header: '状态', accessorFn: r => (r.enabled ? '启用' : '停用') },
      { id: 'lastChange', header: '更新时间', accessorFn: r => new Date(r.updatedAt).toLocaleString() },
      {
        id: 'actions',
        header: '操作',
        cell: ({ row }) => (
          <>
            <Button variant="link" onClick={() => edit({ id: row.original.id })}>
              属性
            </Button>
            <Link
              className="text-sm text-primary hover:underline"
              to="/schedule/log"
              search={{ jobId: row.original.id }}
            >
              执行日志
            </Link>
            {writable && (
              <Button variant="link" onClick={() => act({ kind: 'delete', rows: [row.original] })}>
                删除
              </Button>
            )}
          </>
        )
      }
    ],
    [batch, writable, pagination, data, picked]
  )
  const table = useTable({
    features: dataTableFeatures,
    data,
    columns,
    getRowId: r => r.id,
    state: { pagination },
    onPaginationChange: paginate
  })
  const selected = data.filter(r => picked.includes(r.id))
  const usable = selected.length > 0 && selected.length <= 100
  function reset() {
    pick([])
    paginate(p => ({ ...p, pageIndex: 0 }))
  }
  return (
    <ListPageCard
      title="脚本管理"
      fullscreen={fullscreen}
      filters={
        <>
          <TableSearch
            clearable
            placeholder="搜索脚本名称"
            onSearch={value => {
              search(value)
              reset()
            }}
          />
          <FilterSelect
            label="语言"
            className="w-full md:w-40"
            options={[
              { value: '', label: '所有语言' },
              { value: 'IDCL', label: 'IDCL' },
              { value: 'Ansible', label: 'Ansible' }
            ]}
            value={lang}
            onValueChange={value => {
              setLang(value ?? '')
              reset()
            }}
          />
          <FilterSelect
            label="状态"
            className="w-full md:w-40"
            options={[
              { value: '', label: '所有状态' },
              { value: 'enabled', label: '启用' },
              { value: 'disabled', label: '停用' }
            ]}
            value={status}
            onValueChange={value => {
              setStatus(value ?? '')
              reset()
            }}
          />
        </>
      }
      actions={
        writable && (
          <div className="flex gap-2">
            {!batch && <Button onClick={() => edit({})}>新增脚本</Button>}
            <BatchActions
              active={batch}
              toggle={() => {
                setBatch(!batch)
                pick([])
              }}
              canEdit={usable}
              canDelete={usable}
              edit={() => act({ kind: 'status', rows: selected })}
              remove={() => act({ kind: 'delete', rows: selected })}
            />
          </div>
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
      {selected.length > 100 && <p role="alert">一次最多操作 100 个脚本。</p>}
      {editor && (editor.id || writable) && (
        <ScriptEditor
          key={editor.id ?? 'new'}
          id={editor.id}
          session={session}
          writable={writable}
          close={() => edit(null)}
          saved={script => {
            if (session !== getSessionId()) return
            cache.setQueryData(['script-detail', session, script.id], script)
            edit(null)
            void cache.invalidateQueries({ queryKey: ['event-tasks', session] })
            void query.refetch()
          }}
        />
      )}
      {action && writable && (
        <BatchStatusDrawer
          subject="脚本"
          deleteDescription="删除脚本及其沙箱数据，执行审计保留。"
          update={async (r, enabled) => {
            const queryKey = ['script-detail', session, r.id]
            if (enabled === null) {
              await deleteScript(session, r.id)
              cache.removeQueries({ queryKey, exact: true })
              cache.removeQueries({ queryKey: ['script-history', session, r.id], exact: true })
            } else {
              const updated = await saveScript(session, { id: r.id, enabled })
              if (session !== getSessionId()) throw new Error('登录身份已变更')
              cache.setQueryData(queryKey, updated)
            }
          }}
          change={action}
          close={() => {
            act(null)
            pick([])
          }}
          refresh={() => {
            void cache.invalidateQueries({ queryKey: ['event-tasks', session] })
            void query.refetch()
          }}
        />
      )}
    </ListPageCard>
  )
}
