import { LoadingState } from '@/components/loading-state'
import { RoleUserDrawer } from './role-user-drawer'
import { RolePermissionDrawer, type GrantSnapshot } from './role-permission-drawer'
import { CreateRoleDialog } from './create-role-dialog'
import { RolePropertyEditor } from './role-property-editor'
import { useMemo, useState } from 'react'

import { useQuery } from '@tanstack/react-query'
import { type ColumnDef, type ColumnVisibilityState, type PaginationState, useTable } from '@tanstack/react-table'

import { DataTable } from '@/components/data-table'
import { DeleteConfirmDialog } from '@/components/delete-confirm-dialog'
import { silentOperationToken } from '@/lib/api/silent-operation'
import { OpTokenScopes } from '@/security/op-token-scopes'
import { FeatureAccessTree, type RoleFeatureAccess } from '@/components/feature-access-tree'
import { EntityDrawer } from '@/components/entity-drawer'
import { ListPageCard } from '@/components/list-page-card'
import { QueryState } from '@/components/query-state'
import { TableFillArea } from '@/components/table-fill-area'
import { TableSearch } from '@/components/table-search'
import { TableToolbar } from '@/components/table-toolbar'
import { Button } from '@/components/ui/button'
import { useFullscreenTransition } from '@/hooks/use-fullscreen-transition'
import { usePageClamp } from '@/hooks/use-page-clamp'
import { getSessionId } from '@/lib/auth-session'
import { dataTableFeatures, type DataTableFeatures } from '@/lib/data-table-features'
import { http } from '@/lib/http'
import { IamPermissions } from '@/security/iam-permissions'
import { useAuthStore } from '@/stores/auth/auth-provider'

import { createRoleColumns, type DirectoryRole as Role } from './role-columns'

type Detail = Omit<Role, 'canReadDetail'> & {
  groupId: string
  systemBuiltin: boolean
  deletable: boolean
  editable: boolean
  featureAccess: RoleFeatureAccess[]
  featureCodes: string[]
  effectiveFeatureCodes: string[]
  apiAllowCodes: string[]
  apiDenyCodes: string[]
  grantRevision: number | null
  delegableFeatureCodes: string[]
  effectiveApiCodes: string[]
}

const permissions: [
  keyof Pick<Detail, 'featureCodes' | 'effectiveFeatureCodes' | 'apiAllowCodes' | 'apiDenyCodes' | 'effectiveApiCodes'>,
  string
][] = [
  ['featureCodes', '已配置功能'],
  ['effectiveFeatureCodes', '套餐内功能'],
  ['apiAllowCodes', '显式允许的接口'],
  ['apiDenyCodes', '显式禁止的接口'],
  ['effectiveApiCodes', '套餐内有效接口']
]

export function RoleList() {
  const [members, setMembers] = useState<Role | null>(null)
  const session = getSessionId()
  const allowed = useAuthStore(s =>
    Boolean(s.user?.tenantCode && !s.user.bootstrapAdmin && s.permissions.includes(IamPermissions.usageRoleView))
  )
  const canCreate = useAuthStore(s => s.permissions.includes(IamPermissions.usageRoleCreate))
  const [editImmediately, setEditImmediately] = useState(false)
  const [deleteId, setDeleteId] = useState<string | null>(null)
  const [grant, setGrant] = useState<(GrantSnapshot & { session: string | null }) | null>(null)
  const [creating, setCreating] = useState(false)
  const [keyword, setKeyword] = useState('')
  const [selected, select] = useState<string | null>(null)
  const [pagination, paginate] = useState<PaginationState>({ pageIndex: 0, pageSize: 10 })
  const [columnVisibility, columnsVisible] = useState<ColumnVisibilityState>({})
  const fullscreen = useFullscreenTransition()
  const query = useQuery({
    queryKey: ['tenant-roles', session],
    enabled: allowed,
    queryFn: ({ signal }) => http.get<Role[]>('/usage/roles', { signal })
  })
  const rows = useMemo(
    () =>
      (query.data ?? []).filter(row =>
        [row.name, row.code, row.groupName].some(value => value.toLowerCase().includes(keyword.trim().toLowerCase()))
      ),
    [query.data, keyword]
  )
  const showDetail =
    allowed && selected !== null && Boolean(query.data?.some(r => r.id === selected && r.canReadDetail))
  const detail = useQuery({
    queryKey: ['tenant-role-detail', session, selected],
    enabled: showDetail,
    staleTime: 0,
    refetchOnMount: 'always',
    queryFn: ({ signal }) => http.get<Detail>(`/usage/roles/${encodeURIComponent(selected!)}`, { signal })
  })
  const current = detail.data
  const activeGrant =
    grant && grant.session === session && showDetail && current?.id === grant.id && current.grantRevision != null
      ? grant
      : null
  const columns = useMemo<ColumnDef<DataTableFeatures, Role>[]>(
    () =>
      createRoleColumns((action, role) => {
        if (action === 'members') {
          setMembers(role)
          return
        }
        setEditImmediately(action === 'edit')
        setDeleteId(action === 'delete' ? role.id : null)
        select(role.id)
      }),
    []
  )
  usePageClamp(query.data ? rows.length : undefined, pagination, paginate)
  const table = useTable({
    features: dataTableFeatures,
    data: rows,
    columns,
    getRowId: row => row.id,
    state: { pagination, columnVisibility },
    onPaginationChange: paginate,
    onColumnVisibilityChange: columnsVisible
  })
  if (!allowed) return <QueryState state="empty" title="当前账号无权查看角色" />
  return (
    <ListPageCard
      title="角色管理"
      fullscreen={fullscreen}
      filters={
        <TableSearch
          placeholder="搜索角色名称、编码或部门"
          onSearch={value => {
            setKeyword(value)
            paginate(previous => ({ ...previous, pageIndex: 0 }))
          }}
        />
      }
      actions={
        <TableToolbar
          actions={canCreate && <Button onClick={() => setCreating(true)}>新增角色</Button>}
          table={table}
          isRefreshing={query.isFetching}
          isFullscreen={fullscreen.isFullscreen}
          onRefresh={() => void query.refetch()}
          onToggleFullscreen={fullscreen.toggleFullscreen}
          onResetColumns={() => columnsVisible({})}
        />
      }
    >
      <TableFillArea fullscreen={fullscreen}>
        <DataTable
          table={table}
          isLoading={query.isPending}
          isError={query.isError}
          isShowingPreviousRows={false}
          onRetry={() => void query.refetch()}
          fillHeight
        />
      </TableFillArea>
      {members && session && (
        <RoleUserDrawer scope={{ session, role: members }} open onClose={() => setMembers(null)} />
      )}
      {creating && canCreate && <CreateRoleDialog close={() => setCreating(false)} />}
      {activeGrant && <RolePermissionDrawer role={activeGrant} session={session} onClose={() => setGrant(null)} />}
      <EntityDrawer
        open={showDetail && !activeGrant}
        onClose={() => {
          setGrant(null)
          select(null)
        }}
        title="角色属性"
      >
        {showDetail &&
          (detail.isError ? (
            <QueryState state="error" onRetry={() => void detail.refetch()} />
          ) : detail.isFetching || !current ? (
            <LoadingState label="正在读取角色…" />
          ) : (
            <div className="grid gap-4 overflow-auto p-5">
              <h2 className="font-semibold">{current.name}</h2>
              <dl className="grid gap-2">
                <dt>角色编码</dt>
                <dd>{current.code}</dd>
                <dt>所属部门</dt>
                <dd>{current.groupName}</dd>
                <dt>备注</dt>
                <dd>{current.description || '—'}</dd>
              </dl>
              {!current.systemBuiltin && current.editable && (
                <RolePropertyEditor
                  key={current.id}
                  initiallyOpen={editImmediately}
                  id={current.id}
                  groupId={current.groupId}
                  scope={current.dataScope === 1 ? 'TENANT' : current.dataScope === 2 ? 'DEPT_SUBTREE' : 'DEPT'}
                  name={current.name}
                  description={current.description}
                  session={session}
                />
              )}
              {!current.systemBuiltin && current.deletable && (
                <>
                  <Button variant="destructive" onClick={() => setDeleteId(current.id)}>
                    删除角色
                  </Button>
                  <DeleteConfirmDialog
                    open={deleteId === current.id}
                    onClose={() => setDeleteId(null)}
                    title="删除角色"
                    description={`确定删除角色「${current.name}」吗？仍被用户或邀请码使用的角色不能删除。`}
                    action={async () => {
                      const opToken = await silentOperationToken(OpTokenScopes.usageRoleDelete, session)
                      if (session !== getSessionId()) throw new Error('登录身份已变更')
                      await http.del(`/usage/roles/${encodeURIComponent(current.id)}`, { body: { opToken } })
                    }}
                    invalidateKeys={[
                      ['tenant-roles', session],
                      ['tenant-role-detail', session, current.id]
                    ]}
                    onSuccess={() => select(null)}
                  />
                </>
              )}
              <section>
                <h3 className="font-medium">功能授权范围</h3>
                <p className="text-sm text-muted-foreground">
                  仅在套餐提供且角色授予时生效，访问具体资源还需资源授权。
                </p>
                {current.grantRevision != null && (
                  <Button
                    variant="outline"
                    onClick={() => {
                      if (current.grantRevision != null) {
                        setGrant({ ...current, grantRevision: current.grantRevision, session })
                      }
                    }}
                  >
                    分配功能权限
                  </Button>
                )}
                <FeatureAccessTree features={current.featureAccess} emptyText="没有可分配的功能" />
              </section>
              {permissions.map(([key, label]) => (
                <section key={key}>
                  <h3 className="font-medium">{label}</h3>
                  <ul className="break-all">
                    {current[key].length ? current[key].map(value => <li key={value}>{value}</li>) : <li>无</li>}
                  </ul>
                </section>
              ))}
            </div>
          ))}
      </EntityDrawer>
    </ListPageCard>
  )
}
