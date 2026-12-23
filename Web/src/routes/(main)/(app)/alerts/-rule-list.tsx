import { LoadingState } from '@/components/loading-state'
import { useMemo, useState, type ComponentType, type ReactNode } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useTable, type ColumnDef, type PaginationState } from '@tanstack/react-table'
import { batchSelectionColumn } from '@/components/batch-selection-column'
import { BatchStatusDrawer, type BatchChange } from '@/components/batch-status-drawer'
import { BatchActions } from '@/components/batch-actions'
import { DataTable } from '@/components/data-table'
import { DetailGate } from '@/components/detail-gate'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { DeleteConfirmDialog } from '@/components/delete-confirm-dialog'
import { silentOperationToken } from '@/lib/api/silent-operation'
import { EntityDrawer } from '@/components/entity-drawer'
import { FilterSelect } from '@/components/filter-select'
import { ListPageCard } from '@/components/list-page-card'
import { TableSearch } from '@/components/table-search'
import { Button } from '@/components/ui/button'
import { useFullscreenTransition } from '@/hooks/use-fullscreen-transition'
import { usePageClamp } from '@/hooks/use-page-clamp'
import { getSessionId } from '@/lib/auth-session'
import { dataTableFeatures, type DataTableFeatures } from '@/lib/data-table-features'
import { http } from '@/lib/http'

import { DetailGrid } from '@/components/detail-field'

export interface RuleFormProps<D> {
  session: string
  row?: D
  busy: boolean
  setBusy: (v: boolean) => void
  done: () => void
}
interface BaseRule {
  id: string
  name: string
  enabled: boolean
}
interface RulePage<S extends BaseRule, D extends BaseRule> {
  path: string
  title: string
  placeholder: string
  deleteDescription: string
  writeScope: Parameters<typeof silentOperationToken>[0]
  deleteScope: Parameters<typeof silentOperationToken>[0]
  searchText: (r: S) => string
  columns: ColumnDef<DataTableFeatures, S>[]
  Form: ComponentType<RuleFormProps<D>>
  fields: (r: D) => ReactNode
}
export function RuleList<S extends BaseRule, D extends BaseRule>({
  session,
  writable,
  config
}: {
  session: string
  writable: boolean
  config: RulePage<S, D>
}) {
  const { path, title, placeholder, deleteDescription, writeScope, deleteScope, searchText, Form } = config
  const cache = useQueryClient()
  const [batch, setBatch] = useState(false)
  const [picked, pick] = useState<string[]>([])
  const [change, setChange] = useState<BatchChange<S> | null>(null)
  const [creating, create] = useState(false)
  const [busy, setBusy] = useState(false)
  const [deleting, remove] = useState<D | null>(null)
  const refresh = () => cache.invalidateQueries({ queryKey: [path, session] })
  const fullscreen = useFullscreenTransition()
  const [keyword, search] = useState('')
  const [status, setStatus] = useState('')
  const [id, select] = useState<string | null>(null)
  const [pagination, paginate] = useState<PaginationState>({ pageIndex: 0, pageSize: 10 })
  const query = useQuery({
    queryKey: [path, session],
    gcTime: 0,
    queryFn: ({ signal }) => http.get<S[]>(path, { signal })
  })
  const data = useMemo(
    () =>
      query.isError
        ? []
        : (query.data ?? []).filter(
            rule =>
              (!status || rule.enabled === (status === 'enabled')) &&
              searchText(rule).toLocaleLowerCase().includes(keyword.trim().toLocaleLowerCase())
          ),
    [query.isError, query.data, status, keyword, searchText]
  )
  usePageClamp(query.isSuccess ? data.length : undefined, pagination, paginate)
  const columns = useMemo<ColumnDef<DataTableFeatures, S>[]>(
    () => [
      ...(batch && writable ? [batchSelectionColumn('规则', data, pagination, picked, pick)] : []),
      ...config.columns,
      {
        id: 'properties',
        header: '操作',
        cell: ({ row }) => (
          <Button variant="link" onClick={() => select(row.original.id)}>
            属性
          </Button>
        )
      }
    ],
    [batch, writable, data, pagination, picked, config.columns]
  )
  const table = useTable({
    features: dataTableFeatures,
    data,
    columns,
    getRowId: r => r.id,
    state: { pagination },
    onPaginationChange: paginate
  })
  const selected = data.filter(rule => picked.includes(rule.id))
  const usable = selected.length > 0 && selected.length <= 100
  const resetPage = () => {
    pick([])
    paginate(p => ({ ...p, pageIndex: 0 }))
    select(null)
  }
  return (
    <ListPageCard
      title={title}
      fullscreen={fullscreen}
      filters={
        <>
          <TableSearch
            clearable
            placeholder={placeholder}
            onSearch={value => {
              search(value)
              resetPage()
            }}
          />
          <FilterSelect
            label="状态"
            className="w-full md:w-40"
            value={status}
            options={[
              { value: '', label: '所有状态' },
              { value: 'enabled', label: '启用' },
              { value: 'disabled', label: '停用' }
            ]}
            onValueChange={value => {
              setStatus(value ?? '')
              resetPage()
            }}
          />
        </>
      }
      actions={
        <div className="flex gap-2">
          <Button variant="outline" disabled={query.isFetching} onClick={() => void query.refetch()}>
            刷新
          </Button>
          {writable && (
            <div className="flex gap-2">
              {!batch && <Button onClick={() => create(true)}>新增规则</Button>}
              <BatchActions
                active={batch}
                toggle={() => {
                  setBatch(!batch)
                  pick([])
                }}
                canEdit={usable}
                canDelete={usable}
                edit={() => setChange({ kind: 'status', rows: selected })}
                remove={() => setChange({ kind: 'delete', rows: selected })}
              />
            </div>
          )}
        </div>
      }
    >
      <DataTable
        table={table}
        isLoading={query.isPending}
        isError={query.isError}
        isShowingPreviousRows={false}
        onRetry={() => void query.refetch()}
      />
      {selected.length > 100 && <p role="alert">一次最多操作 100 条规则。</p>}
      {change && writable && (
        <BatchStatusDrawer
          change={change}
          subject={title}
          deleteDescription={deleteDescription}
          close={() => {
            setChange(null)
            pick([])
          }}
          refresh={() => {
            void refresh()
          }}
          update={async (r, enabled) => {
            const opToken = await silentOperationToken(enabled === null ? deleteScope : writeScope, session)
            if (session !== getSessionId()) throw new Error('登录身份已变更')
            if (enabled === null)
              await http.del(`${path}/${encodeURIComponent(r.id)}`, { body: { opToken }, skipAuthRefresh: true })
            else await http.post(path, { id: r.id, enabled, opToken }, { skipAuthRefresh: true })
            await cache.invalidateQueries({ queryKey: [path, session, r.id], exact: true })
          }}
        />
      )}
      {creating && writable && (
        <Dialog
          open
          onOpenChange={open => {
            if (!open && !busy) create(false)
          }}
        >
          <DialogContent className="max-h-[85dvh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>新增{title}</DialogTitle>
            </DialogHeader>
            <Form
              session={session}
              busy={busy}
              setBusy={setBusy}
              done={() => {
                create(false)
                void refresh()
              }}
            />
          </DialogContent>
        </Dialog>
      )}
      {deleting && writable && (
        <DeleteConfirmDialog
          open
          onClose={() => remove(null)}
          title={`删除${title}`}
          description={`确定删除“${deleting.name}”？${deleteDescription}`}
          action={async () => {
            const opToken = await silentOperationToken(deleteScope, session)
            if (session !== getSessionId()) throw new Error('登录身份已变更')
            return http.del(`${path}/${encodeURIComponent(deleting.id)}`, { body: { opToken }, skipAuthRefresh: true })
          }}
          onSuccess={() => {
            select(null)
            void refresh()
          }}
        />
      )}
      {id && data.some(r => r.id === id) && (
        <RuleDetail
          key={id}
          config={config}
          writable={writable}
          remove={remove}
          saved={() => {
            select(null)
            void refresh()
          }}
          session={session}
          id={id}
          onClose={() => select(null)}
        />
      )}
    </ListPageCard>
  )
}
function RuleDetail<S extends BaseRule, D extends BaseRule>({
  config,
  session,
  id,
  onClose,
  writable,
  remove,
  saved
}: {
  session: string
  id: string
  onClose: () => void
  writable: boolean
  config: RulePage<S, D>
  remove: (rule: D) => void
  saved: () => void
}) {
  const { path, title, fields, Form } = config
  const [editing, edit] = useState(false)
  const [busy, setBusy] = useState(false)
  const query = useQuery({
    queryKey: [path, session, id],
    enabled: !editing,
    queryFn: ({ signal }) => http.get<D>(`${path}/${encodeURIComponent(id)}`, { signal }),
    gcTime: 0,
    retry: false
  })
  return (
    <EntityDrawer open closeDisabled={busy} title={`${title}属性`} onClose={onClose}>
      <DetailGate
        query={query}
        requireFresh={!editing}
        skeleton={<LoadingState label="正在读取规则…" />}
        errorTitle="无法读取规则属性"
      >
        {rule =>
          editing && writable ? (
            <Form session={session} row={rule} busy={busy} setBusy={setBusy} done={saved} />
          ) : (
            <DetailGrid className="overflow-auto p-4">
              {fields(rule)}
              {writable && (
                <div className="flex gap-2">
                  <Button onClick={() => edit(true)}>编辑</Button>
                  <Button variant="outline" onClick={() => remove(rule)}>
                    删除
                  </Button>
                </div>
              )}
            </DetailGrid>
          )
        }
      </DetailGate>
    </EntityDrawer>
  )
}
