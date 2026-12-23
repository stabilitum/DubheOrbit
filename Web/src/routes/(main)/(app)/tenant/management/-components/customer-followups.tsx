import { LoadingState } from '@/components/loading-state'
import { useState, useRef, type FormEvent } from 'react'
import { useQuery } from '@tanstack/react-query'
import { EntityDrawer } from '@/components/entity-drawer'
import { QueryState } from '@/components/query-state'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Textarea } from '@/components/ui/textarea'
import { getSessionId } from '@/lib/auth-session'
import { toast } from '@/components/ui/toast'
import { ApiError, http } from '@/lib/http'
import { IamPermissions } from '@/security/iam-permissions'
import { useAuthStore } from '@/stores/auth/auth-provider'

type Customer = { name: string; code: string; assignmentRevision: string }
type Entry = { id: string; author: string; createdAt: string; note: string }

export function FollowupAction({ customer }: { customer: Customer }) {
  const session = getSessionId()
  const allowed = useAuthStore(s => s.user?.permissions?.includes(IamPermissions.customerFollowup))
  const [open, setOpen] = useState(false)
  if (!allowed || !session) return null
  return (
    <>
      <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
        客户跟进
      </Button>
      {open && (
        <History
          key={`${session}:${customer.code}:${customer.assignmentRevision}`}
          customer={customer}
          session={session}
          close={() => setOpen(false)}
        />
      )}
    </>
  )
}

function History({ customer, session, close }: { customer: Customer; session: string; close: () => void }) {
  const [cursors, setCursors] = useState<(string | null)[]>([null])
  const [adding, setAdding] = useState(false)
  const before = cursors.at(-1)
  const url = `/tenant/customers/${encodeURIComponent(customer.code)}/followups`
  const query = useQuery({
    queryKey: ['customer-followups', session, customer.code, customer.assignmentRevision, before],
    queryFn: ({ signal }) =>
      http.get<{ list: Entry[]; next: string | null }>(url, {
        signal,
        query: { before: before ?? undefined },
        silent: true
      }),
    retry: false,
    gcTime: 0,
    refetchInterval: 15000
  })
  return (
    <EntityDrawer open onClose={close} title="客户跟进" badge={customer.name}>
      <div className="grid gap-3 overflow-y-auto p-4">
        {query.isError ? (
          <QueryState state="error" title="无法读取当前客户的跟进记录" onRetry={() => void query.refetch()} />
        ) : query.isPending ? (
          <LoadingState label="正在读取跟进记录…" />
        ) : (
          <>
            <Button onClick={() => setAdding(true)}>添加跟进</Button>
            {query.data.list.length === 0 ? (
              <QueryState state="empty" title="暂无跟进记录" />
            ) : (
              query.data.list.map(item => (
                <article key={item.id} className="grid gap-1 rounded-md border p-3">
                  <div className="text-sm text-muted-foreground">
                    {item.author} · {new Date(item.createdAt).toLocaleString()}
                  </div>
                  <p className="break-words whitespace-pre-wrap">{item.note}</p>
                </article>
              ))
            )}
            <div className="flex justify-end gap-2">
              <Button variant="outline" disabled={cursors.length === 1} onClick={() => setCursors(c => c.slice(0, -1))}>
                上一页
              </Button>
              <Button
                variant="outline"
                disabled={!query.data.next}
                onClick={() => {
                  const next = query.data.next
                  if (next) setCursors(c => [...c, next])
                }}
              >
                下一页
              </Button>
            </div>
            {adding && (
              <AddFollowup
                url={url}
                revision={customer.assignmentRevision}
                session={session}
                close={() => setAdding(false)}
                onScopeChanged={close}
                saved={() => {
                  setAdding(false)
                  setCursors([null])
                  if (!before) void query.refetch()
                }}
              />
            )}
          </>
        )}
      </div>
    </EntityDrawer>
  )
}

function AddFollowup({
  url,
  revision,
  session,
  close,
  onScopeChanged,
  saved
}: {
  url: string
  revision: string
  session: string
  close: () => void
  onScopeChanged: () => void
  saved: () => void
}) {
  const lock = useRef(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    if (lock.current || session !== getSessionId()) return
    const note = String(new FormData(e.currentTarget).get('note') ?? '').trim()
    if (!note) {
      setError('请填写跟进内容')
      return
    }
    lock.current = true
    setBusy(true)
    setError('')
    try {
      await http.post(url, { assignmentRevision: revision, note }, { silent: true, skipAuthRefresh: true })
      if (session === getSessionId()) saved()
    } catch (cause) {
      if (session !== getSessionId()) return
      if (cause instanceof ApiError && [403, 409].includes(cause.status ?? 0)) {
        toast.add({ type: 'error', title: cause.message || '客户归属已变更，跟进记录未保存' })
        onScopeChanged()
        return
      }
      setError(cause instanceof Error ? cause.message : '未能保存跟进记录')
    } finally {
      lock.current = false
      setBusy(false)
    }
  }
  return (
    <Dialog
      open
      onOpenChange={open => {
        if (!open && !lock.current) close()
      }}
    >
      <DialogContent>
        <DialogHeader>
          <DialogTitle>添加跟进</DialogTitle>
        </DialogHeader>
        <form className="grid gap-3" onSubmit={submit}>
          <label>
            跟进内容
            <Textarea name="note" maxLength={2000} required disabled={busy} />
          </label>
          {error && <p role="alert">{error}</p>}
          <div className="flex justify-end gap-2">
            <Button type="button" variant="outline" disabled={busy} onClick={close}>
              取消
            </Button>
            <Button type="submit" disabled={busy}>
              保存跟进
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  )
}
