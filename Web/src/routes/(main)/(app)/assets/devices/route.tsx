import { LoadingState } from '@/components/loading-state'
import { ChoiceField } from '@/components/choice-field'
import { listPlatforms } from '@/lib/api/platforms'
import {
  applyMonitoringPreset,
  readDeviceMonitoring,
  databaseProfile,
  testRegisteredDatabase
} from '@/lib/api/device-wizard'
import { MonitoringEditor } from './-monitoring-editor'
import { DeviceWizard } from './-wizard'
import { CrossTenantTransfers } from '@/components/cross-tenant-transfers'
import { DeviceClaim } from './-claim'
import { CapabilityDrawer } from './-capabilities'
import { DeviceOwnerTransfer } from './-transfer'
import { TransferRequestDrawer } from './-transfer-request'
import { TransferTickets } from './-transfer-tickets'
import type { TransferTarget } from '@/lib/api/department-transfers'
import { CreatorGrantRevocation, DeviceAccessRules } from './-access-rules'
import { useAuthStore } from '@/stores/auth/auth-provider'
import { IamPermissions } from '@/security/iam-permissions'
import { directoryPermissions, focusRemoteWorkspace } from '@/lib/remote-workspace'
import { usePermission } from '@/hooks/use-permission'
import { toast } from '@/components/ui/toast'
import { useCallback, useEffect, useMemo, useRef, useState, type SetStateAction } from 'react'
import { createFileRoute } from '@tanstack/react-router'
import type { ColumnDef, PaginationState } from '@tanstack/react-table'
import { DataTable } from '@/components/data-table'
import { ListPageCard } from '@/components/list-page-card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { DetailField, DetailGrid } from '@/components/detail-field'
import { describeProbes } from '@/lib/device-probes'
import { useFullscreenTransition } from '@/hooks/use-fullscreen-transition'
import { useListTable } from '@/hooks/use-list-table'
import { batchDevices, listDevices, type InventoryDevice } from '@/lib/api/inventory'
import { BatchActions } from '@/components/batch-actions'
import { pageSelectionColumn } from '@/components/batch-selection-column'
import { EntityDrawer, useDrawerExit } from '@/components/entity-drawer'
import { DeviceImport } from '@/components/device-import'
import { DeleteConfirmDialog } from '@/components/delete-confirm-dialog'
import { FilterSelect } from '@/components/filter-select'
import { useMutation, useQuery } from '@tanstack/react-query'
import { wizardGroups } from '@/lib/device-group'
import { deviceGroupChoices, listAssetGroups } from '@/lib/api/asset-groups'
import { getSessionId, getSessionSignal } from '@/lib/auth-session'
import { http } from '@/lib/http'
import type { DataTableFeatures } from '@/lib/data-table-features'

export const Route = createFileRoute('/(main)/(app)/assets/devices')({ component: Inventory })
const statuses: Record<string, string> = { online: '在线', offline: '离线', warning: '告警', unknown: '未知' }
function Inventory() {
  const session = getSessionId()
  return <DeviceList key={session} session={session} />
}
function DatabaseConnectionTest({ deviceId, protocol }: { deviceId: string; protocol: string }) {
  const profile = databaseProfile(protocol)
  const test = useMutation({
    mutationFn: () => testRegisteredDatabase(deviceId, protocol, getSessionSignal()),
    retry: false
  })
  if (!profile) return null
  const supportsTest = profile.operations.some(operation => operation === 'test_connection')
  return (
    <div className="space-y-1">
      <Button variant="outline" disabled={test.isPending || !supportsTest} onClick={() => test.mutate()}>
        {test.isPending ? '正在验证' : '验证'} {profile.label} 账号连接
      </Button>
      {!supportsTest && <p>此驱动暂未开放试连</p>}
      {test.isError && <p role="alert">{test.error.message}</p>}
      {test.isSuccess && <p role="status">数据库认证通过</p>}
    </div>
  )
}
function DeviceMonitoringDetails({ device, session }: { device: InventoryDevice; session: string | null }) {
  const state = useQuery({
    queryKey: ['device-monitoring', session, device.id],
    queryFn: ({ signal }) => readDeviceMonitoring(device.id, session, signal),
    retry: false,
    gcTime: 0
  })
  const platforms = useQuery({
    queryKey: ['device-monitoring-platforms', session, device.type],
    queryFn: ({ signal }) => listPlatforms(signal),
    enabled: state.isSuccess && state.data.createdAt === 0,
    retry: false,
    gcTime: 0
  })
  const preset = platforms.data?.find(p => p.name === device.type && p.defaults.monitoring?.enabled)
  const apply = useMutation({
    mutationFn: () => {
      if (!preset) throw new Error('当前选型没有监控预设')
      return applyMonitoringPreset(device.id, preset, session, getSessionSignal())
    },
    retry: false,
    onSettled: () => {
      if (session === getSessionId()) void state.refetch()
    }
  })
  const config = state.isSuccess ? state.data : null
  const [editing, edit] = useState<typeof config>(null)
  return (
    <section aria-label="设备监控" className="space-y-2 px-4 pb-4">
      <h3 className="font-medium">SNMP 监控</h3>
      {state.isPending && <LoadingState label="正在读取监控配置" />}
      {state.isError && <p role="alert">{state.error.message}</p>}
      {config &&
        (config.createdAt > 0 ? (
          <DetailGrid>
            <DetailField label="配置状态">{config.enabled ? '已保存，已启用' : '已保存，已停用'}</DetailField>
            <DetailField label="版本及端口">
              {config.version} · {config.port}
            </DetailField>
            <DetailField label="上次采集">
              {config.lastPolledAt ? new Date(config.lastPolledAt).toLocaleString() : '尚无采集记录'}
            </DetailField>
          </DetailGrid>
        ) : (
          <p>尚未保存监控配置</p>
        ))}
      {config && (
        <Button
          variant="outline"
          disabled={state.isFetching || apply.isPending || !!editing}
          onClick={() => edit(config)}
        >
          {config.createdAt ? '编辑监控配置' : '新增监控配置'}
        </Button>
      )}
      {editing && (
        <MonitoringEditor
          initial={editing}
          id={device.id}
          session={session}
          close={() => {
            edit(null)
            void state.refetch()
          }}
        />
      )}
      {config?.createdAt === 0 && platforms.isError && (
        <Button variant="outline" onClick={() => void platforms.refetch()}>
          重新读取选型
        </Button>
      )}
      {config?.createdAt === 0 && preset && (
        <Button disabled={apply.isPending || !!editing} onClick={() => apply.mutate()}>
          应用平台监控预设
        </Button>
      )}
      {apply.isError && <p role="alert">{apply.error.message}</p>}
      <Button variant="outline" disabled={state.isFetching || apply.isPending} onClick={() => void state.refetch()}>
        重新核对监控
      </Button>
    </section>
  )
}
function DeviceList({ session }: { session: string | null }) {
  const fullscreen = useFullscreenTransition()
  const permission = usePermission()
  const actorId = useAuthStore(state => state.user?.id)
  const isTenantAdmin = useAuthStore(state =>
    state.roles.some(code => ['admin', 'tenant.owner', 'tenant.admin'].includes(code))
  )
  const remote = permission.hasAnyPermission(directoryPermissions)
  const isDepartmentManager = useAuthStore(state => state.roles.includes('dept.manager'))
  const home = useAuthStore(state => state.user?.primaryGroupId)
  const canRequest =
    (isTenantAdmin || isDepartmentManager) && permission.hasPermission(IamPermissions.assetsTransferRequest)
  const canReview =
    (isTenantAdmin || isDepartmentManager) && permission.hasPermission(IamPermissions.assetsTransferReview)
  const canExecute = isTenantAdmin && permission.hasPermission(IamPermissions.assetsTransferExecute)
  const canBatchTransfer = isTenantAdmin && canRequest
  const canCreate = permission.hasPermission(IamPermissions.assetsDeviceCreate)
  const canManage = permission.hasPermission(IamPermissions.assetsDeviceManage)
  const [batch, setBatch] = useState(false)
  const [selectedRows, setSelectedRows] = useState<TransferTarget[]>([])
  const picked = useMemo(() => selectedRows.map(row => row.id), [selectedRows])
  const pageRows = useRef<InventoryDevice[]>([])
  const pick = useCallback((action: SetStateAction<string[]>) => {
    const page = pageRows.current
    setSelectedRows(previous => {
      const ids = typeof action === 'function' ? action(previous.map(row => row.id)) : action
      const known = new Map([...page, ...previous].map(row => [row.id, row] as const))
      return ids.flatMap(id => {
        const row = known.get(id)
        return row
          ? [{ id, name: row.name, departmentId: row.departmentId, ownershipVersion: row.ownershipVersion }]
          : []
      })
    })
  }, [])
  const [request, setRequest] = useState<{ key: number; open: boolean; devices: TransferTarget[] }>({
    key: 0,
    open: false,
    devices: []
  })
  function startRequest(devices: TransferTarget[]) {
    select(null)
    setRequest(previous => ({ key: previous.key + 1, open: true, devices }))
  }
  const [intent, setIntent] = useState<{ kind: 'group' | 'delete'; ids: string[]; single?: InventoryDevice } | null>(
    null
  )
  const { exitRef, afterExit } = useDrawerExit()
  const [group, setGroup] = useState('')
  const groups = useQuery({
    queryKey: ['device-batch-groups', session],
    queryFn: ({ signal }) => listAssetGroups(signal),
    enabled: canManage && intent?.kind === 'group',
    gcTime: 0
  })
  const [adding, add] = useState(false)
  const targets = intent?.single ? [intent.single] : selectedRows
  const department = targets[0]?.departmentId
  const sameDepartment = targets.every(row => row.departmentId === department)
  const groupChoices = deviceGroupChoices(sameDepartment ? wizardGroups(groups.data ?? [], department) : [])
  const [editing, edit] = useState<InventoryDevice | null>(null)
  const [keyword, search] = useState('')
  const [status, filter] = useState('')
  const [selectedId, select] = useState<string | null>(null)
  const opening = useRef<AbortController | null>(null)
  useEffect(() => () => opening.current?.abort(), [])
  const openProperties = useCallback(
    async (id: string) => {
      if (!session || session !== getSessionId()) return
      if (!session.startsWith('shadow-')) {
        select(id)
        return
      }
      opening.current?.abort()
      const controller = new AbortController()
      opening.current = controller
      select(null)
      try {
        await http.post<void>(
          '/platform/shadow/events',
          { deviceId: id },
          {
            signal: controller.signal,
            silent: true,
            skipAuthRefresh: true
          }
        )
        if (!controller.signal.aborted && session === getSessionId() && pageRows.current.some(row => row.id === id)) {
          select(id)
        }
      } catch {
        if (!controller.signal.aborted && session === getSessionId()) {
          toast.add({ title: '设备访问记录未获确认，请重新打开属性', type: 'error' })
        }
      } finally {
        if (opening.current === controller) opening.current = null
      }
    },
    [session, select]
  )
  const buildQuery = useCallback(
    ({ pageIndex, pageSize }: PaginationState) => ({
      queryKey: ['inventory', session, keyword, status, pageIndex, pageSize],
      queryFn: (signal: AbortSignal) => listDevices({ keyword, status, page: pageIndex + 1, pageSize }, signal)
    }),
    [session, keyword, status]
  )
  const buildColumns = useCallback(
    (): ColumnDef<DataTableFeatures, InventoryDevice>[] => [
      ...(batch && (canManage || canBatchTransfer) ? [pageSelectionColumn<InventoryDevice>('设备', picked, pick)] : []),
      { accessorKey: 'name', header: '设备名称' },
      { accessorKey: 'address', header: '地址', cell: ({ row }) => row.original.address || row.original.ip || '—' },
      { accessorKey: 'type', header: '平台' },
      { accessorKey: 'groupName', header: '分组' },
      { accessorKey: 'status', header: '状态', cell: ({ row }) => statuses[row.original.status] ?? '未知' },
      {
        id: 'actions',
        header: '操作',
        cell: ({ row }) => (
          <>
            {remote && (
              <Button
                variant="link"
                onClick={() => {
                  if (!focusRemoteWorkspace(row.original.id))
                    toast.add({ title: '请允许打开远程工作区窗口', type: 'error' })
                }}
              >
                远程连接
              </Button>
            )}
            <Button variant="link" onClick={() => void openProperties(row.original.id)}>
              属性
            </Button>
          </>
        )
      }
    ],
    [remote, batch, canManage, canBatchTransfer, picked, pick, openProperties]
  )
  const { query, table, resetPage } = useListTable<InventoryDevice, Awaited<ReturnType<typeof listDevices>>>({
    buildQuery,
    buildColumns,
    getRowId: row => row.id,
    revalidateScope: true,
    showPreviousRows: false
  })
  // 只用当前名册确认单台设备仍然可见；编辑草稿保留原版本，避免后台刷新覆盖用户输入。
  const rows = query.isSuccess ? query.data.list : undefined
  useEffect(() => {
    pageRows.current = rows ?? []
  }, [rows])
  const editable = canManage && editing && rows?.some(row => row.id === editing.id) ? editing : null
  const visibleGroupTarget = query.isSuccess && (!intent?.single || rows?.some(row => row.id === intent.single?.id))
  useEffect(() => {
    if (query.isPending) return
    if (editing && !editable) edit(null)
    if (selectedId && !rows?.some(row => row.id === selectedId)) select(null)
    if (intent && (!canManage || !visibleGroupTarget)) setIntent(null)
  }, [query.isPending, rows, editing, editable, selectedId, intent, canManage, visibleGroupTarget])
  function done() {
    setIntent(null)
    setGroup('')
    pick([])
    void query.refetch()
  }
  const update = useMutation({
    mutationFn: (ids: string[]) => batchDevices(session, ids, group),
    onSuccess: () => {
      if (getSessionId() !== session) return
      afterExit(done)
      toast.add({ title: '设备分组已保存', type: 'success' })
    }
  })
  function editGroup(single?: InventoryDevice) {
    update.reset()
    setGroup(single?.groupName === '默认分组' ? 'DEFAULT' : (single?.groupId ?? ''))
    setIntent({ kind: 'group', ids: single ? [single.id] : [...picked], single })
    select(null)
  }
  const device = query.isSuccess ? query.data.list.find(row => row.id === selectedId) : undefined
  return (
    <ListPageCard
      title="设备管理"
      description="查看已授权的设备及连接方式。"
      fullscreen={fullscreen}
      actions={
        <>
          {!batch && (canRequest || canReview || canExecute) && (
            <TransferTickets
              session={session}
              canReview={canReview}
              canExecute={canExecute}
              onExecuted={() => void query.refetch()}
            />
          )}
          {!batch &&
            permission.hasAnyPermission([
              IamPermissions.assetsCapabilityRequest,
              IamPermissions.assetsCapabilityApprove
            ]) && (
              <CapabilityDrawer
                session={session}
                canRequest={permission.hasPermission(IamPermissions.assetsCapabilityRequest)}
                canApprove={permission.hasPermission(IamPermissions.assetsCapabilityApprove)}
                changed={() => void query.refetch()}
              />
            )}
          {!batch && permission.hasPermission('asset.cross.review') && <CrossTenantTransfers />}
          {!batch && permission.hasPermission('asset.ownership.claim') && (
            <DeviceClaim session={session} onChange={() => void query.refetch()} />
          )}
          {canCreate && !batch && (
            <Button size="sm" onClick={() => add(true)}>
              添加设备
            </Button>
          )}
          {!batch && canCreate && permission.hasPermission(IamPermissions.assetsDeviceImport) && (
            <DeviceImport onSaved={() => void query.refetch()} />
          )}
          {canManage && (
            <BatchActions
              active={batch}
              toggle={() => {
                setBatch(!batch)
                pick([])
              }}
              canEdit={query.isSuccess && picked.length > 0 && picked.length <= 500}
              canDelete={query.isSuccess && query.data.canBatchDelete && picked.length > 0 && picked.length <= 500}
              edit={() => editGroup()}
              remove={() => setIntent({ kind: 'delete', ids: [...picked] })}
            />
          )}
          {canBatchTransfer && !canManage && (
            <Button
              size="sm"
              variant="outline"
              onClick={() => {
                setBatch(!batch)
                pick([])
              }}
            >
              {batch ? '退出批量操作' : '批量操作'}
            </Button>
          )}
          {batch && canBatchTransfer && (
            <Button
              size="sm"
              variant="outline"
              disabled={!query.isSuccess || !picked.length || picked.length > 100}
              onClick={() => startRequest([...selectedRows])}
            >
              申请跨部门转移（{picked.length}）
            </Button>
          )}
        </>
      }
      filters={
        <>
          <Input
            className="w-64"
            aria-label="搜索设备"
            placeholder="搜索名称、地址或位置"
            maxLength={128}
            value={keyword}
            onChange={e => {
              search(e.target.value)
              pick([])
              resetPage()
            }}
          />
          <ChoiceField
            className="h-9 rounded-md border px-2"
            aria-label="设备状态"
            value={status}
            onValueChange={value => {
              filter(value)
              pick([])
              resetPage()
            }}
            options={[
              { value: '', label: '全部状态' },
              ...Object.entries(statuses).map(([key, label]) => ({ value: key, label: label }))
            ]}
          />
        </>
      }
    >
      {canRequest && (
        <TransferRequestDrawer
          key={request.key}
          open={request.open}
          session={session}
          targets={request.devices}
          close={() => setRequest(previous => ({ ...previous, open: false }))}
          saved={() => {
            setRequest(previous => ({ ...previous, open: false }))
            pick([])
            setBatch(false)
          }}
          refresh={() => {
            pick([])
            void query.refetch()
          }}
        />
      )}
      {canManage && visibleGroupTarget && intent?.kind === 'group' && (
        <EntityDrawer
          exitRef={exitRef}
          open
          title={intent.single ? '修改设备分组' : '批量修改设备分组'}
          closeDisabled={update.isPending}
          onClose={() => setIntent(null)}
        >
          <div className="grid gap-4 p-4">
            <p>
              {intent.single
                ? `${intent.single.name}：当前分组为 ${intent.single.groupName}。`
                : `已选 ${intent.ids.length} 台设备，只修改分组。任一设备无权操作时，全部保持原样。`}
            </p>
            <fieldset disabled={!groups.isSuccess || update.isPending}>
              <FilterSelect
                label="目标分组"
                value={group}
                options={groupChoices}
                onValueChange={value => setGroup(value ?? '')}
              />
            </fieldset>
            {groups.isError && (
              <Button variant="outline" onClick={() => void groups.refetch()}>
                重新加载分组
              </Button>
            )}
            {update.isError && <p role="alert">{update.error.message}</p>}
            <Button
              disabled={
                update.isPending ||
                group === (intent.single?.groupName === '默认分组' ? 'DEFAULT' : intent.single?.groupId) ||
                !groups.isSuccess ||
                !groupChoices.some(option => option.value === group)
              }
              onClick={() => update.mutate(intent.ids)}
            >
              保存
            </Button>
          </div>
        </EntityDrawer>
      )}
      {canManage && query.isSuccess && query.data.canBatchDelete && intent?.kind === 'delete' && (
        <DeleteConfirmDialog
          open
          title="删除所选设备"
          description={`将删除所选的 ${intent.ids.length} 台设备，此操作不可恢复。`}
          onClose={() => setIntent(null)}
          action={() => batchDevices(session, intent.ids)}
          onSuccess={done}
        />
      )}
      {((adding && canCreate) || editable) && (
        <DeviceWizard
          session={session}
          initialDevice={editable ?? undefined}
          close={() => {
            if (editing) void query.refetch()
            add(false)
            edit(null)
          }}
          saved={message => {
            edit(null)
            add(false)
            toast.add({ title: message })
            void query.refetch()
          }}
        />
      )}
      <DataTable
        table={table}
        isLoading={query.isPending}
        isError={query.isError}
        isShowingPreviousRows={false}
        onRetry={() => void query.refetch()}
      />
      {device && (
        <EntityDrawer open title={device.name} description="设备属性" onClose={() => select(null)}>
          <DetailGrid className="overflow-auto p-4">
            <DetailField label="地址">{device.address || device.ip || '—'}</DetailField>
            <DetailField label="连接选型">{device.type}</DetailField>
            <DetailField label="设备分组">{device.groupName}</DetailField>
            <DetailField label="负责人 ID">{device.ownerId || '未指定'}</DetailField>
            <DetailField label="节点">{device.nodeName || '—'}</DetailField>
            <DetailField label="首选协议">{device.protocol.toUpperCase()}</DetailField>
            <DetailField label="连接方式">
              {device.layout?.methods.map(m => `${m.protocol.toUpperCase()} (${m.port})`).join('、') ||
                device.protocol.toUpperCase()}
            </DetailField>
            <DetailField label="状态探测">{describeProbes(device.probeConfig)}</DetailField>
            {device.sshHostKeyFingerprint && (
              <DetailField label="SSH 主机密钥指纹">{device.sshHostKeyFingerprint}</DetailField>
            )}
            {(device.protocol === 'rdp' || device.layout?.methods.some(m => m.protocol === 'rdp')) && (
              <DetailField label="验证 RDP 服务器证书">{device.rdpValidateCertificate ? '开启' : '关闭'}</DetailField>
            )}
            <DetailField label="状态">{statuses[device.status] ?? '未知'}</DetailField>
            <DetailField label="备注">{device.description || '—'}</DetailField>
          </DetailGrid>
          {canManage && <DeviceMonitoringDetails key={device.id} device={device} session={session} />}
          {canRequest && (isTenantAdmin || home === device.departmentId) && (
            <div className="px-4 pb-4">
              <Button variant="outline" onClick={() => startRequest([device])}>
                申请跨部门转移
              </Button>
            </div>
          )}
          {canManage && device.ownerId && (device.ownerId === actorId || isTenantAdmin || isDepartmentManager) && (
            <DeviceOwnerTransfer
              key={JSON.stringify([device.id, device.ownerId, device.departmentId])}
              session={session}
              device={device}
              previousOwnerId={device.ownerId}
              onChange={() => void query.refetch()}
            />
          )}
          {canManage && (device.ownerId === actorId || isTenantAdmin) && (
            <CreatorGrantRevocation
              key={device.id}
              session={session}
              id={device.id}
              onChange={() => void query.refetch()}
            />
          )}
          {(permission.hasPermission(IamPermissions.assetsGrantManage) ||
            permission.hasPermission(IamPermissions.assetsDenyManage)) && (
            <DeviceAccessRules
              key={device.id}
              session={session}
              device={device}
              canGrant={permission.hasPermission(IamPermissions.assetsGrantManage)}
              canDeny={permission.hasPermission(IamPermissions.assetsDenyManage)}
              onChange={() => void query.refetch()}
            />
          )}
          {permission.hasPermission(IamPermissions.assetsDeviceTest) && (
            <div className="space-y-2 px-4 pb-4">
              {device.layout?.methods
                .filter(m => databaseProfile(m.protocol))
                .map(m => (
                  <DatabaseConnectionTest
                    key={JSON.stringify([device.id, device.editRevision, m.protocol])}
                    deviceId={device.id}
                    protocol={m.protocol}
                  />
                ))}
            </div>
          )}
          {canManage && (
            <div className="flex gap-2 px-4 pb-4">
              <Button
                onClick={() => {
                  edit(device)
                  select(null)
                }}
              >
                编辑设备
              </Button>
              <Button variant="outline" onClick={() => editGroup(device)}>
                修改分组
              </Button>
            </div>
          )}
        </EntityDrawer>
      )}
    </ListPageCard>
  )
}
