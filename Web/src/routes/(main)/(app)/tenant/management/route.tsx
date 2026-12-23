import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { TenantStatusSheet } from '@/components/tenant-status-sheet'
import { ShadowLogin } from '@/components/shadow-login'
import { http } from '@/lib/http'
import { useMemo, useState } from 'react'
import { Button } from '@/components/ui/button'
import { CodeDecisionDialog } from '@/components/tenant-code-decision-dialog'
import { createFileRoute } from '@tanstack/react-router'

import { CustomerTransfer } from './-components/customer-transfer'
import { DeviceImport } from '@/components/device-import'
import { FollowupAction } from './-components/customer-followups'
import { TenantList } from './-components/tenant-list'

import { Tabs, TabsContent, TabsList, TabsTrigger, TabsIndicator } from '@/components/ui/tabs'
import { TenantCodeRequests } from '@/components/tenant-code-requests'
import { getSessionId } from '@/lib/auth-session'

import type { ColumnDef } from '@tanstack/react-table'
import { PlatformDirectory } from '@/components/platform-directory'
import type { DataTableFeatures } from '@/lib/data-table-features'
import { TextCell } from '@/components/text-cell'
import { StatusBadge } from '@/components/status-cell'
import { IamPermissions } from '@/security/iam-permissions'
import { useAuthStore } from '@/stores/auth/auth-provider'

type Customer = {
  name: string
  code: string
  enabled: boolean
  packageName: string
  canProposeCode: boolean
  canChangePackage: boolean
  sessionEpoch: string
  canTransfer: boolean
  assignmentRevision: string
  activeAccountCount: number
}
const customerColumns = (): ColumnDef<DataTableFeatures, Customer>[] => [
  { accessorKey: 'name', header: '客户名称', cell: ({ row }) => <TextCell value={row.original.name} /> },
  { accessorKey: 'code', header: '客户代码' },
  { accessorKey: 'packageName', header: '已购套餐', cell: ({ row }) => <TextCell value={row.original.packageName} /> },
  { accessorKey: 'activeAccountCount', header: '启用账号数' },
  {
    accessorKey: 'enabled',
    header: '状态',
    cell: ({ row }) => (
      <StatusBadge tone={row.original.enabled ? 'success' : 'neutral'} label={row.original.enabled ? '启用' : '停用'} />
    )
  }
]

function CustomerProposal({ customer }: { customer: Customer }) {
  const [version, setVersion] = useState<string | null>(null)
  const [submitted, setSubmitted] = useState<string | null>(null)
  const session = getSessionId()
  return (
    <>
      {submitted === customer.assignmentRevision && <span role="status">申请已提交，等待平台审批</span>}
      <Button size="sm" variant="outline" onClick={() => setVersion(customer.assignmentRevision)}>
        申请改码
      </Button>
      {session && version === customer.assignmentRevision && (
        <CodeDecisionDialog
          session={session}
          decision={{ action: 'submit', customer }}
          close={() => setVersion(null)}
          completed={() => {
            setVersion(null)
            setSubmitted(customer.assignmentRevision)
          }}
        />
      )}
    </>
  )
}
function CustomerVisit({ customer }: { customer: Customer }) {
  const session = getSessionId()
  const [open, show] = useState(false)
  const client = useQueryClient()
  const key = ['platform', session, 'tenant-visit'] as const
  const current = useQuery({
    queryKey: key,
    queryFn: ({ signal }) =>
      http.get<{ reviewReady: boolean; visit: { visitId: string; tenantCode: string } | null }>(
        '/platform/tenant-visit',
        { signal, silent: true }
      ),
    refetchInterval: 15_000
  })
  const leave = useMutation({
    mutationFn: (id: string) => http.del(`/platform/tenant-visit/${id}`, { silent: true }),
    onSettled: () => client.invalidateQueries({ queryKey: key })
  })
  const visit = current.data?.visit
  if (visit?.tenantCode === customer.code)
    return (
      <Button variant="outline" disabled={leave.isPending} onClick={() => leave.mutate(visit.visitId)}>
        结束应急访问
      </Button>
    )
  return (
    <>
      <Button variant="outline" disabled={!current.data?.reviewReady || !!visit || !session} onClick={() => show(true)}>
        应急访问
      </Button>
      {open && session && (
        <TenantStatusSheet
          tenant={{ ...customer, session, epoch: customer.sessionEpoch, action: 'visit', packageId: '' }}
          close={() => {
            show(false)
            void client.invalidateQueries({ queryKey: key })
          }}
        />
      )}
    </>
  )
}

const operatorColumns =
  (
    followup: boolean,
    transfer: boolean,
    proposal: boolean,
    changePackage: boolean,
    createDevice: boolean,
    emergency: boolean
  ) =>
  (): ColumnDef<DataTableFeatures, Customer>[] => [
    ...customerColumns(),
    ...(followup || transfer || proposal || changePackage || createDevice || emergency
      ? [
          {
            id: 'actions',
            header: '操作',
            cell: ({ row }: { row: { original: Customer } }) => (
              <div className="flex gap-2">
                {emergency && row.original.enabled && <CustomerVisit customer={row.original} />}
                {emergency && row.original.enabled && <ShadowLogin tenant={row.original} />}
                {createDevice && row.original.enabled && <DeviceImport customer={row.original.code} />}
                {changePackage && row.original.canChangePackage && (
                  <CustomerTransfer customer={row.original} mode="package" />
                )}
                {proposal && row.original.canProposeCode && <CustomerProposal customer={row.original} />}
                {followup && <FollowupAction customer={row.original} />}
                {transfer && row.original.canTransfer && <CustomerTransfer customer={row.original} />}
              </div>
            )
          }
        ]
      : [])
  ]

function Management() {
  const user = useAuthStore(state => state.user)
  const followup = !!user?.permissions?.includes(IamPermissions.customerFollowup)
  const transfer = !!user?.permissions?.includes(IamPermissions.customerTransfer)
  const proposal = !!user?.permissions?.includes(IamPermissions.customerProposeCode)
  const changePackage = !!user?.permissions?.includes(IamPermissions.customerPackage)
  const emergency = !!user?.permissions?.includes('feature.system.customer-operations.emergency')
  const createDevice = !!user?.permissions?.includes(IamPermissions.customerDeviceCreate)
  const buildColumns = useMemo(
    () => operatorColumns(followup, transfer, proposal, changePackage, createDevice, emergency),
    [followup, transfer, proposal, changePackage, createDevice, emergency]
  )
  if (!user) return null
  if (!user.bootstrapAdmin)
    return user.permissions?.includes(IamPermissions.operatorCustomers) ? (
      <PlatformDirectory key={user.sessionId} kind="customers" buildColumns={buildColumns} />
    ) : (
      <p>无权查看运营客户。</p>
    )
  return <PlatformManagement key={user.sessionId} />
}

function PlatformManagement() {
  const session = getSessionId()
  return (
    <Tabs defaultValue="directory">
      <TabsList variant="line">
        <TabsTrigger value="directory">租户目录</TabsTrigger>
        <TabsTrigger value="requests">改码审批</TabsTrigger>
        <TabsIndicator />
      </TabsList>
      <TabsContent value="directory">
        <TenantList />
      </TabsContent>
      <TabsContent value="requests">{session && <TenantCodeRequests key={session} session={session} />}</TabsContent>
    </Tabs>
  )
}
export const Route = createFileRoute('/(main)/(app)/tenant/management')({
  component: Management
})
