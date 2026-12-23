import { LoadingState } from '@/components/loading-state'
import { NodataReport } from './nodata-report'
import { useCallback, useEffect, useState } from 'react'
import type { ColumnDef, PaginationState } from '@tanstack/react-table'
import { DataTable } from '@/components/data-table'
import { DeleteConfirmDialog } from '@/components/delete-confirm-dialog'
import { WatermarkLayer } from '@/components/watermark-layer'
import { ReviewForm } from '@/components/review-form'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { useDetailQuery } from '@/hooks/use-detail-query'
import { useListTable } from '@/hooks/use-list-table'
import type { PageResp } from '@/lib/api/types'
import { getSessionId } from '@/lib/auth-session'
import type { DataTableFeatures } from '@/lib/data-table-features'
import { http } from '@/lib/http'
import { sha256Hex } from '@/lib/sha256-hex'
import { OpTokenScopes } from '@/security/op-token-scopes'

const base = '/user-center/device-diagnoses'
const states = { open: '未关闭', expired: '已到期', closed: '已关闭' }
type Ticket = {
  id: string
  customer: string
  operator: string
  deviceId: string
  openedAt: string | null
  received: boolean
  state: keyof typeof states
  expiresAt: string
}
type Observation = { name: string; status: string; checkedAt: number | null; expiresAt: string }
const fields = [
  ['deviceId', '设备编号', 64],
  ['operatorCode', '诊断人员租户代码', 48],
  ['operatorLogin', '诊断人员用户名', 128],
  ['reason', '授权原因', 256]
] as const
const values = (f: FormData) => fields.map(([key]) => String(f.get(key) ?? '').trim())

export function DeviceDiagnoses({
  session,
  canApprove,
  canRead
}: {
  session: string
  canApprove: boolean
  canRead: boolean
}) {
  const [creating, create] = useState(false)
  const [report, showReport] = useState<Ticket | null>(null)
  const [reading, read] = useState<Ticket | null>(null)
  const [closing, close] = useState<Ticket | null>(null)
  const buildQuery = useCallback(
    ({ pageIndex, pageSize }: PaginationState) => ({
      queryKey: ['device-diagnoses', session, pageIndex, pageSize],
      queryFn: (signal: AbortSignal) =>
        http.get<PageResp<Ticket>>(base, { signal, query: { page: pageIndex + 1, pageSize }, silent: true })
    }),
    [session]
  )
  const buildColumns = useCallback(
    (): ColumnDef<DataTableFeatures, Ticket>[] => [
      { accessorKey: 'customer', header: '客户租户' },
      { accessorKey: 'deviceId', header: '目标设备' },
      { accessorKey: 'operator', header: '实际诊断人员' },
      {
        accessorKey: 'expiresAt',
        header: '截止时间',
        cell: ({ row }) => new Date(row.original.expiresAt).toLocaleString()
      },
      {
        accessorKey: 'openedAt',
        header: '首次查看',
        cell: ({ row }) => (row.original.openedAt ? new Date(row.original.openedAt).toLocaleString() : '尚未查看')
      },
      { accessorKey: 'state', header: '工单状态', cell: ({ row }) => states[row.original.state] },
      {
        id: 'actions',
        header: '操作',
        cell: ({ row: { original: r } }) =>
          r.state === 'open' && (
            <>
              {canRead && r.received && (
                <Button variant="link" onClick={() => read(r)}>
                  查看设备状态
                </Button>
              )}
              {((r.received && canRead) || (!r.received && canApprove)) && (
                <Button variant="link" onClick={() => showReport(r)}>
                  无数据规则变更
                </Button>
              )}
              <Button variant="link" onClick={() => close(r)}>
                关闭工单
              </Button>
            </>
          )
      }
    ],
    [canRead, canApprove]
  )
  const { table, query } = useListTable<Ticket, PageResp<Ticket>>({
    buildColumns,
    buildQuery,
    getRowId: r => r.id,
    revalidateScope: true,
    showPreviousRows: false
  })
  useEffect(() => {
    if (!reading) return
    const timeout = window.setTimeout(() => read(null), Math.max(0, Date.parse(reading.expiresAt) - Date.now()))
    return () => window.clearTimeout(timeout)
  }, [reading])
  useEffect(() => {
    if (!report) return
    const timer = window.setTimeout(() => showReport(null), Math.max(0, Date.parse(report.expiresAt) - Date.now()))
    return () => window.clearTimeout(timer)
  }, [report])
  const visible =
    reading && canRead && !query.isError && query.data?.list.some(r => r.id === reading.id && r.state === 'open')
  return (
    <section className="grid min-w-0 grid-cols-1 gap-3">
      <p>具名工单有效期 15 分钟。查看设备状态为只读；调整已有无数据规则的等待时间须由客户另行批准。</p>
      {canApprove && (
        <Button className="justify-self-start" onClick={() => create(true)}>
          新增设备诊断工单
        </Button>
      )}
      <DataTable
        isShowingPreviousRows={false}
        table={table}
        isLoading={query.isPending}
        isError={query.isError}
        onRetry={() => void query.refetch()}
        emptyTitle="暂无设备诊断工单"
      />
      {report &&
        (report.received ? canRead : canApprove) &&
        !query.isError &&
        query.data?.list.some(r => r.id === report.id && r.state === 'open') && (
          <NodataReport ticket={report} session={session} close={() => showReport(null)} />
        )}
      {visible && <ReadStatus key={reading.id} ticket={reading} session={session} close={() => read(null)} />}
      {closing && (
        <DeleteConfirmDialog
          open
          onClose={() => close(null)}
          title="关闭设备诊断工单"
          description="关闭后，诊断人员将不能再次读取该设备的状态。"
          confirmLabel="关闭工单"
          pendingLabel="正在关闭"
          successMessage="工单已关闭"
          invalidateKeys={[['device-diagnoses', session]]}
          action={async () => {
            if (getSessionId() !== session) throw new Error('登录身份已变更')
            await http.post(`${base}/${closing.id}/close`, {}, { silent: true, skipAuthRefresh: true })
            read(null)
          }}
        />
      )}
      {creating && canApprove && (
        <Dialog
          open
          onOpenChange={open => {
            if (!open) create(false)
          }}
        >
          <DialogContent className="max-h-[85dvh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>新增设备诊断工单</DialogTitle>
            </DialogHeader>
            <ReviewForm
              session={session}
              disabled={false}
              title="签发工单"
              scope={async f => {
                const [device, code, login, reason] = values(f)
                return (
                  OpTokenScopes.diagnosisIssuePrefix +
                  (await sha256Hex([device, code.toLowerCase(), login, reason].join('\0')))
                )
              }}
              send={async (f, opToken) => {
                const [deviceId, operatorCode, operatorLogin, reason] = values(f)
                await http.post(
                  base,
                  { deviceId, operatorCode, operatorLogin, reason, opToken },
                  { silent: true, skipAuthRefresh: true }
                )
                create(false)
                await query.refetch()
              }}
            >
              {fields.map(([key, label, length]) => (
                <label key={key}>
                  {label}
                  <Input name={key} required maxLength={length} autoComplete="off" />
                </label>
              ))}
            </ReviewForm>
          </DialogContent>
        </Dialog>
      )}
    </section>
  )
}
function ReadStatus({ ticket, session, close }: { ticket: Ticket; session: string; close: () => void }) {
  const query = useDetailQuery(
    ['diagnosis-reading', session, ticket.id],
    (id, signal) => http.get<Observation>(`${base}/${id}/status`, { signal, silent: true, skipAuthRefresh: true }),
    ticket.id,
    { revalidateScope: true }
  )
  return (
    <Dialog
      open
      onOpenChange={open => {
        if (!open) close()
      }}
    >
      <DialogContent>
        <WatermarkLayer text={ticket.operator} panel />
        <DialogHeader>
          <DialogTitle>只读设备诊断</DialogTitle>
        </DialogHeader>
        <p>
          实际操作者：{ticket.operator} · 客户：{ticket.customer}
        </p>
        {query.isError ? (
          <p role="alert">无法读取，请确认工单和设备授权仍有效。</p>
        ) : !query.isFetching && query.data ? (
          <dl>
            <dt>设备</dt>
            <dd>{query.data.name}</dd>
            <dt>状态</dt>
            <dd>{query.data.status}</dd>
            <dt>最近观测</dt>
            <dd>{query.data.checkedAt === null ? '尚无观测' : new Date(query.data.checkedAt).toLocaleString()}</dd>
          </dl>
        ) : (
          <LoadingState label="正在读取设备状态…" />
        )}
      </DialogContent>
    </Dialog>
  )
}
