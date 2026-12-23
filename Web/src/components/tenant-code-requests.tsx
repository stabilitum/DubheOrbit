import { useCallback, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import type { ColumnDef, PaginationState } from '@tanstack/react-table'
import { DataTable } from '@/components/data-table'
import { Button } from '@/components/ui/button'
import { useListTable } from '@/hooks/use-list-table'
import type { PageResp } from '@/lib/api/types'
import type { DataTableFeatures } from '@/lib/data-table-features'
import { http } from '@/lib/http'
import { CodeDecisionDialog, type Decision } from './tenant-code-decision-dialog'

const states = {
  pending: '待审批',
  approved: '已批准',
  rejected: '已拒绝',
  withdrawn: '已撤回',
  expired: '已过期',
  stale: '已失效'
}
export type CodeRequest = {
  id: string
  oldCode: string
  newCode: string
  reason: string
  resolution: string | null
  mine: boolean
  applicant: string | null
  expiresAt: string
  state: keyof typeof states
}

export function TenantCodeRequests({ session, tenantCode }: { session: string; tenantCode?: string }) {
  const [decision, setDecision] = useState<Decision | null>(null)
  const [notice, setNotice] = useState('')
  const client = useQueryClient()
  const base = tenantCode ? '/tenant/code-requests' : '/platform/code-requests'
  const buildQuery = useCallback(
    ({ pageIndex, pageSize }: PaginationState) => ({
      queryKey: ['code-requests', session, base, pageIndex, pageSize],
      queryFn: (signal: AbortSignal) =>
        http.get<PageResp<CodeRequest>>(base, { signal, query: { page: pageIndex + 1, pageSize }, silent: true })
    }),
    [base, session]
  )
  const buildColumns = useCallback(
    (): ColumnDef<DataTableFeatures, CodeRequest>[] => [
      { accessorKey: 'oldCode', header: '原代码' },
      { accessorKey: 'newCode', header: '申请代码' },
      { accessorKey: 'applicant', header: '申请人' },
      { accessorKey: 'reason', header: '申请原因' },
      { accessorKey: 'state', header: '状态', cell: ({ row }) => states[row.original.state] },
      {
        accessorKey: 'expiresAt',
        header: '有效至',
        cell: ({ row }) => new Date(row.original.expiresAt).toLocaleString()
      },
      { accessorKey: 'resolution', header: '处理原因' },
      {
        id: 'actions',
        header: '操作',
        cell: ({ row: { original: q } }) =>
          q.state === 'pending' &&
          (tenantCode ? (
            q.mine && (
              <Button variant="link" onClick={() => setDecision({ action: 'withdraw', request: q })}>
                撤回
              </Button>
            )
          ) : (
            <>
              <Button variant="link" onClick={() => setDecision({ action: 'approve', request: q })}>
                批准
              </Button>
              <Button variant="link" onClick={() => setDecision({ action: 'reject', request: q })}>
                拒绝
              </Button>
            </>
          ))
      }
    ],
    [tenantCode]
  )
  const { query, table } = useListTable<CodeRequest, PageResp<CodeRequest>>({
    buildQuery,
    buildColumns,
    getRowId: row => row.id,
    showPreviousRows: false
  })
  return (
    <section className="grid gap-3">
      <div className="flex items-center justify-between">
        <h2 className="font-medium">租户改码申请</h2>
        {tenantCode && query.isSuccess && <Button onClick={() => setDecision({ action: 'submit' })}>申请改码</Button>}
      </div>
      {notice && <p role="status">{notice}</p>}
      <DataTable
        table={table}
        isLoading={query.isPending}
        isError={query.isError}
        isShowingPreviousRows={false}
        onRetry={() => void query.refetch()}
        emptyTitle="暂无改码申请"
      />
      {decision && (
        <CodeDecisionDialog
          session={session}
          tenantCode={tenantCode}
          decision={decision}
          close={() => setDecision(null)}
          completed={state => {
            setDecision(null)
            setNotice(state === 'pending' ? '申请已提交，租户代码尚未变更。' : `处理结果：${states[state]}`)
            void client.invalidateQueries({ queryKey: ['code-requests', session] })
            void client.invalidateQueries({ queryKey: ['platform', session] })
          }}
        />
      )}
    </section>
  )
}
