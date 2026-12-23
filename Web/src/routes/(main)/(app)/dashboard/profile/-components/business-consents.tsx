import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import type { ColumnDef, PaginationState } from '@tanstack/react-table'
import { DashboardOverview } from '@/components/dashboard-overview'
import { NoticeInbox } from '@/components/notice-inbox'
import { useAuthStore } from '@/stores/auth/auth-provider'
import { DataTable } from '@/components/data-table'
import { DeleteConfirmDialog } from '@/components/delete-confirm-dialog'
import { operationAuthorization } from '@/components/platform-verification'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { useListTable } from '@/hooks/use-list-table'
import type { PageResp } from '@/lib/api/types'
import { getSessionId } from '@/lib/auth-session'
import type { DataTableFeatures } from '@/lib/data-table-features'
import { http } from '@/lib/http'
import { sha256Hex } from '@/lib/sha256-hex'
import { OpTokenScopes } from '@/security/op-token-scopes'

const base = '/user-center/business-consents'
const states = {
  active: '有效',
  expired: '已到期',
  withdrawn: '已撤销',
  stale: '已失效',
  available: '待接受',
  accepted: '本次登录已接受'
}
type Consent = {
  id: string
  operatorCode: string
  operatorLogin: string
  expiresAt: string
  state: keyof typeof states
}
type ReceivedConsent = { id: string; subjectCode: string; subjectLogin: string; expiresAt: string; accepted: boolean }
export function BusinessConsents({ session, received = false }: { session: string; received?: boolean }) {
  const cache = received ? 'received-business-consents' : 'my-business-consents'
  const [issuing, setIssuing] = useState(false)
  const [removing, setRemoving] = useState<Consent | null>(null)
  const [opened, setOpened] = useState<string | null>(null)
  const [view, setView] = useState<'notices' | 'overview'>('notices')
  const user = useAuthStore(state => state.user)
  const client = useQueryClient()
  const buildQuery = useCallback(
    ({ pageIndex, pageSize }: PaginationState) => ({
      queryKey: [cache, session, pageIndex, pageSize],
      queryFn: async (signal: AbortSignal) => {
        const options = { signal, query: { page: pageIndex + 1, pageSize }, silent: true }
        if (!received) return http.get<PageResp<Consent>>(base, options)
        const result = await http.get<PageResp<ReceivedConsent>>(`${base}/received`, options)
        return {
          ...result,
          list: result.list.map((r): Consent => ({
            id: r.id,
            operatorCode: r.subjectCode,
            operatorLogin: r.subjectLogin,
            expiresAt: r.expiresAt,
            state: r.accepted ? 'accepted' : 'available'
          }))
        }
      }
    }),
    [session, cache, received]
  )
  const buildColumns = useCallback(
    (): ColumnDef<DataTableFeatures, Consent>[] => [
      { accessorKey: 'operatorCode', header: received ? '授权人租户' : '受托租户' },
      { accessorKey: 'operatorLogin', header: received ? '授权人用户名' : '受托用户名' },
      {
        accessorKey: 'expiresAt',
        header: '有效至',
        cell: ({ row }) => new Date(row.original.expiresAt).toLocaleString()
      },
      { accessorKey: 'state', header: '状态', cell: ({ row }) => states[row.original.state] },
      {
        id: 'actions',
        header: '操作',
        cell: ({ row }) =>
          (received || row.original.state === 'active') && (
            <>
              {received && row.original.state === 'accepted' && (
                <>
                  {(['notices', 'overview'] as const).map(kind => (
                    <Button
                      key={kind}
                      variant="link"
                      onClick={() => {
                        setView(kind)
                        setOpened(row.original.id)
                      }}
                    >
                      {kind === 'notices' ? '代办收件箱' : '代办分析台'}
                    </Button>
                  ))}
                </>
              )}
              <Button variant="link" onClick={() => setRemoving(row.original)}>
                {received ? (row.original.state === 'accepted' ? '退出' : '接受') : '撤销'}
              </Button>
            </>
          )
      }
    ],
    [received]
  )
  const { table, query } = useListTable<Consent, PageResp<Consent>>({
    buildQuery,
    buildColumns,
    getRowId: r => r.id,
    showPreviousRows: false,
    revalidateScope: true
  })
  const active =
    !query.isError && received && query.data?.list.find(row => row.id === opened && row.state === 'accepted')
  const expiry = active ? Date.parse(active.expiresAt) : 0
  useEffect(() => {
    if (!expiry) return
    const timer = window.setTimeout(() => setOpened(null), Math.max(0, expiry - Date.now()))
    return () => window.clearTimeout(timer)
  }, [expiry])
  const action = !received ? 'withdraw' : removing?.state === 'accepted' ? 'leave' : 'accept'
  const verb = action === 'withdraw' ? '撤销' : action === 'leave' ? '退出' : '接受'
  return (
    <section className="grid gap-3">
      <div className="flex items-center justify-between">
        <h2 className="font-medium">{received ? '我收到的业务代办授权' : '我签发的业务代办授权'}</h2>
        {!received && <Button onClick={() => setIssuing(true)}>新增授权</Button>}
      </div>
      <p className="text-sm text-muted-foreground">
        {received
          ? '接受后仅在本次登录有效，退出后不能重复接受。此处不会切换主账号。'
          : '同意仅对指定账号有效，15 分钟后自动到期，可随时撤销。'}
      </p>
      <DataTable
        isShowingPreviousRows={false}
        table={table}
        isLoading={query.isPending}
        isError={query.isError}
        onRetry={() => void query.refetch()}
        emptyTitle="暂无代办授权"
      />
      {active && session === getSessionId() && (
        <section aria-label="代办身份" className="grid gap-2">
          <div className="flex items-center justify-between">
            <span>
              当前操作者：{user?.username}；代办目标：[{active.operatorCode}]{active.operatorLogin}
            </span>
            <Button variant="outline" onClick={() => setOpened(null)}>
              {view === 'notices' ? '关闭收件箱' : '关闭分析台'}
            </Button>
          </div>
          {view === 'notices' ? (
            <NoticeInbox key={active.id} consent={active.id} />
          ) : (
            <DashboardOverview key={active.id} consent={active.id} />
          )}
        </section>
      )}
      {issuing && (
        <Issue
          session={session}
          close={() => setIssuing(false)}
          completed={() => {
            setIssuing(false)
            void client.invalidateQueries({ queryKey: ['my-business-consents', session] })
          }}
        />
      )}
      {removing && (
        <DeleteConfirmDialog
          open
          title={`${verb}代办授权`}
          description={`${verb}与 [${removing.operatorCode}]${removing.operatorLogin} 的代办授权？`}
          confirmLabel={verb}
          pendingLabel={`${verb}中`}
          successMessage={`授权已${verb}`}
          errorMessage={`${verb}失败`}
          invalidateKeys={[[cache, session]]}
          onClose={() => setRemoving(null)}
          action={async () => {
            if (session !== getSessionId()) throw new Error('登录身份已变更')
            await http.post(`${base}/${removing.id}/${action}`, {}, { silent: true, skipAuthRefresh: true })
          }}
        />
      )}
    </section>
  )
}
function Issue({ session, close, completed }: { session: string; close: () => void; completed: () => void }) {
  const verification = operationAuthorization(session)
  const pending = useRef(false)
  const [busy, setBusy] = useState(false),
    [error, setError] = useState('')
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    if (pending.current || !verification.ready || session !== getSessionId()) return
    const form = e.currentTarget,
      fields = new FormData(form)
    const value = (name: string) => String(fields.get(name) ?? '').trim()
    const operatorCode = value('operatorCode'),
      operatorLogin = value('operatorLogin'),
      reason = value('reason')
    pending.current = true
    setBusy(true)
    setError('')
    try {
      const hash = await sha256Hex([operatorCode.toLowerCase(), operatorLogin, reason].join('\0'))
      const opToken = await verification.authorize(OpTokenScopes.businessConsentPrefix + hash)
      if (!form.isConnected || session !== getSessionId()) return
      await http.post(base, { operatorCode, operatorLogin, reason, opToken }, { silent: true, skipAuthRefresh: true })
      if (session === getSessionId()) completed()
    } catch (cause) {
      if (form.isConnected && session === getSessionId()) {
        setError(cause instanceof Error ? cause.message : '授权失败')
      }
    } finally {
      pending.current = false
      setBusy(false)
    }
  }
  return (
    <Dialog
      open
      onOpenChange={open => {
        if (!open && !pending.current) close()
      }}
    >
      <DialogContent>
        <DialogHeader>
          <DialogTitle>新增业务代办授权</DialogTitle>
        </DialogHeader>
        <form onSubmit={submit}>
          <fieldset className="grid gap-3" disabled={busy}>
            <label>
              受托租户代码
              <Input name="operatorCode" required maxLength={48} autoComplete="off" />
            </label>
            <label>
              受托用户名
              <Input name="operatorLogin" required maxLength={128} autoComplete="off" />
            </label>
            <label>
              授权原因
              <Input name="reason" required maxLength={256} />
            </label>

            {error && <p role="alert">{error}</p>}
            <Button type="submit" disabled={!verification.ready}>
              确认授权
            </Button>
          </fieldset>
        </form>
      </DialogContent>
    </Dialog>
  )
}
