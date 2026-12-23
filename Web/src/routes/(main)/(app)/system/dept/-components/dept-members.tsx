import { ChoiceField } from '@/components/choice-field'
import { UserEditorFields } from '@/components/user-editor-fields'
import { useCallback, useState } from 'react'
import type { ColumnDef, PaginationState } from '@tanstack/react-table'

import { UserContactProperties } from '@/components/user-contact-properties'
import { EntityDrawer } from '@/components/entity-drawer'
import { Button } from '@/components/ui/button'
import { DataTable } from '@/components/data-table'
import { TableSearch } from '@/components/table-search'
import { useListTable } from '@/hooks/use-list-table'
import { getDeptMembers, type DeptMember } from '@/lib/api/dept'
import type { PageResp } from '@/lib/api/types'
import { getSessionId } from '@/lib/auth-session'
import type { DataTableFeatures } from '@/lib/data-table-features'

type PickMember = (member: DeptMember) => void

function columns(select: (id: string) => void, onPick?: PickMember): ColumnDef<DataTableFeatures, DeptMember>[] {
  return [
    { accessorKey: 'username', header: '用户名' },
    { accessorKey: 'status', header: '状态', cell: ({ row }) => (row.original.status ? '启用' : '停用') },
    { accessorKey: 'primaryGroup', header: '主部门', cell: ({ row }) => (row.original.primaryGroup ? '是' : '否') },
    {
      id: 'actions',
      header: '操作',
      cell: ({ row }) =>
        onPick ? (
          <Button type="button" variant="link" disabled={!row.original.status} onClick={() => onPick(row.original)}>
            选为负责人
          </Button>
        ) : row.original.canReadDetail ? (
          <Button variant="link" onClick={() => select(row.original.id)}>
            属性
          </Button>
        ) : (
          '—'
        )
    }
  ]
}

export function DeptMembers({
  id,
  platformTenant,
  onPick
}: {
  id: string | number
  platformTenant?: string
  onPick?: PickMember
}) {
  const session = getSessionId()
  const [keyword, setKeyword] = useState('')
  const [status, setStatus] = useState('')
  const [selected, select] = useState<string | null>(null)
  const buildColumns = useCallback(() => columns(select, onPick), [onPick])
  const buildQuery = useCallback(
    ({ pageIndex, pageSize }: PaginationState) => ({
      queryKey: ['department-members', session, platformTenant ?? null, id, keyword, status, pageIndex, pageSize],
      queryFn: (signal: AbortSignal) =>
        getDeptMembers(
          id,
          {
            page: pageIndex + 1,
            pageSize,
            keyword,
            status: status === '' ? undefined : status === 'enabled'
          },
          signal,
          platformTenant
        )
    }),
    [session, platformTenant, id, keyword, status]
  )
  const { query, table, resetPage } = useListTable<DeptMember, PageResp<DeptMember>>({
    buildQuery,
    buildColumns,
    getRowId: row => row.id,
    showPreviousRows: false
  })
  const show = Boolean(
    platformTenant === undefined &&
    session &&
    selected &&
    query.isSuccess &&
    query.data.list.some(row => row.id === selected && row.canReadDetail)
  )
  return (
    <section className="grid gap-4 py-4">
      <div className="flex flex-wrap items-center gap-3">
        <TableSearch
          clearable
          placeholder="搜索用户名"
          maxLength={128}
          onSearch={value => {
            setKeyword(value)
            select(null)
            resetPage()
          }}
        />
        <ChoiceField
          aria-label="筛选用户状态"
          value={status}
          onValueChange={value => {
            setStatus(value)
            select(null)
            resetPage()
          }}
          options={[
            { value: '', label: '全部状态' },
            { value: 'enabled', label: '启用' },
            { value: 'disabled', label: '停用' }
          ]}
        />
        {platformTenant === undefined && session && (
          <UserEditorFields key={session + id} session={session} department={String(id)} />
        )}
      </div>
      <DataTable
        table={table}
        isLoading={query.isPending}
        isError={query.isError}
        isShowingPreviousRows={false}
        onRetry={() => void query.refetch()}
      />
      <EntityDrawer open={show} title="用户属性" onClose={() => select(null)}>
        {show && session && selected && <UserContactProperties key={selected} id={selected} session={session} />}
      </EntityDrawer>
    </section>
  )
}
