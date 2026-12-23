import { ChoiceField } from '@/components/choice-field'
import { useCallback, useState } from 'react'
import type { ColumnDef, PaginationState } from '@tanstack/react-table'
import { DataTable } from '@/components/data-table'
import { ReviewForm } from '@/components/review-form'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogTitle, DialogHeader } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { useListTable } from '@/hooks/use-list-table'
import type { PageResp } from '@/lib/api/types'
import type { DataTableFeatures } from '@/lib/data-table-features'
import { http } from '@/lib/http'
import { sha256Hex } from '@/lib/sha256-hex'
import { OpTokenScopes } from '@/security/op-token-scopes'

type Visit = {
  id: string
  actor: string
  target: string
  reason: string
  startedAt: number
  ended: boolean
  outcome: 'verified' | 'escalated' | null
  note: string | null
}
const base = '/user-center/emergency-reviews'
export function EmergencyReviews({ session }: { session: string }) {
  const [selected, select] = useState<Visit | null>(null)
  const buildQuery = useCallback(
    ({ pageIndex, pageSize }: PaginationState) => ({
      queryKey: ['emergency-reviews', session, pageIndex, pageSize],
      queryFn: (signal: AbortSignal) =>
        http.get<PageResp<Visit>>(base, { signal, query: { page: pageIndex + 1, pageSize }, silent: true })
    }),
    [session]
  )
  const buildColumns = useCallback(
    (): ColumnDef<DataTableFeatures, Visit>[] => [
      { accessorKey: 'actor', header: '实际操作者' },
      { accessorKey: 'target', header: '目标租户' },
      { accessorKey: 'reason', header: '进入原因' },
      {
        accessorKey: 'startedAt',
        header: '开始时间',
        cell: ({ row }) => new Date(row.original.startedAt).toLocaleString()
      },
      {
        id: 'status',
        header: '状态',
        cell: ({ row: { original: r } }) =>
          r.outcome === 'verified' ? '已核实' : r.outcome === 'escalated' ? '需要跟进' : r.ended ? '待复核' : '访问中'
      },
      { accessorKey: 'note', header: '复核说明' },
      {
        id: 'actions',
        header: '操作',
        cell: ({ row: { original: r } }) => (
          <Button variant="link" disabled={!r.ended || !!r.outcome} onClick={() => select(r)}>
            提交复核
          </Button>
        )
      }
    ],
    []
  )
  const { table, query } = useListTable<Visit, PageResp<Visit>>({
    buildQuery,
    buildColumns,
    getRowId: r => r.id,
    showPreviousRows: false,
    revalidateScope: true
  })
  return (
    <section className="grid gap-3">
      <h2>分派给我的平台应急访问</h2>
      <DataTable
        isShowingPreviousRows={false}
        table={table}
        isLoading={query.isPending}
        isError={query.isError}
        onRetry={() => void query.refetch()}
        emptyTitle="暂无应急复核记录"
      />
      {selected && !query.isError && query.data?.list.some(r => r.id === selected.id && r.ended && !r.outcome) && (
        <Dialog
          open
          onOpenChange={open => {
            if (!open) select(null)
          }}
        >
          <DialogContent>
            <DialogHeader>
              <DialogTitle>提交独立复核结论</DialogTitle>
            </DialogHeader>
            <p>
              {selected.actor} → {selected.target}：{selected.reason}
            </p>
            <ReviewForm
              session={session}
              title="确认提交"
              disabled={false}
              scope={async f =>
                OpTokenScopes.emergencyFindingPrefix +
                (await sha256Hex([selected.id, String(f.get('outcome')), String(f.get('note')).trim()].join('\0')))
              }
              send={async (f, opToken) => {
                await http.post(
                  `${base}/${selected.id}/finding`,
                  { opToken, outcome: f.get('outcome'), note: String(f.get('note')).trim() },
                  { silent: true, skipAuthRefresh: true }
                )
                select(null)
                await query.refetch()
              }}
            >
              <label>
                结论
                <ChoiceField
                  name="outcome"
                  required
                  defaultValue=""
                  aria-label="结论"
                  options={[
                    { value: '', label: '请选择', disabled: true },
                    { value: 'verified', label: '已核实' },
                    { value: 'escalated', label: '需要跟进' }
                  ]}
                />
              </label>
              <label>
                复核说明
                <Input required name="note" maxLength={512} />
              </label>
            </ReviewForm>
          </DialogContent>
        </Dialog>
      )}
    </section>
  )
}
