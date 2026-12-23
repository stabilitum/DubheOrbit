import { useRef, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Dialog, DialogContent, DialogTitle, DialogHeader } from '@/components/ui/dialog'
import { ReviewForm } from '@/components/review-form'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { OpTokenScopes } from '@/security/op-token-scopes'
import type { CodeRequest } from './tenant-code-requests'

export type Decision =
  | { action: 'submit'; customer?: { code: string; assignmentRevision: string } }
  | { action: 'withdraw' | 'approve' | 'reject'; request: CodeRequest }
type Props = {
  session: string
  tenantCode?: string
  decision: Decision
  close: () => void
  completed: (state: CodeRequest['state']) => void
}
export function CodeDecisionDialog(props: Props) {
  const { session, tenantCode, decision, close, completed } = props
  const [busy, setBusy] = useState(false),
    [error, setError] = useState('')
  const lock = useRef(false)
  const action = decision.action
  const review = action === 'approve' || action === 'reject'
  const title = { submit: '提交改码申请', withdraw: '撤回改码申请', approve: '批准改码申请', reject: '拒绝改码申请' }[
    action
  ]
  async function send(fields: FormData, token?: string) {
    if (lock.current || session !== getSessionId()) return
    lock.current = true
    setBusy(true)
    setError('')
    try {
      const reason = fields.get('reason')
      let result: CodeRequest['state'] = 'pending'
      if (decision.action === 'submit') {
        await http.post(
          decision.customer
            ? `/tenant/customers/${encodeURIComponent(decision.customer.code)}/code-requests`
            : '/tenant/code-requests',
          {
            ...(decision.customer
              ? { assignmentRevision: decision.customer.assignmentRevision }
              : { oldCode: tenantCode }),
            newCode: fields.get('newCode'),
            reason
          },
          { silent: true }
        )
      } else {
        const { id } = decision.request
        const response = await http.post<{ state: CodeRequest['state'] }>(
          review ? `/platform/code-requests/${id}/review` : `/tenant/code-requests/${id}/withdraw`,
          review ? { opToken: token, approve: action === 'approve', reason } : { reason },
          { silent: true }
        )
        result = response.state
      }
      if (session === getSessionId()) completed(result)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : '提交失败')
    } finally {
      lock.current = false
      setBusy(false)
    }
  }
  const fields = (
    <>
      {decision.action === 'submit' && decision.customer && (
        <p>为客户 {decision.customer.code} 提交申请，批准后才会生效。</p>
      )}
      {decision.action === 'submit' ? (
        <label>
          新代码
          <Input name="newCode" required maxLength={48} pattern="[A-Za-z][A-Za-z0-9_\-]{0,47}" />
        </label>
      ) : (
        <p>
          {decision.request.oldCode} → {decision.request.newCode}：{decision.request.reason}
        </p>
      )}
      <label>
        原因
        <Input name="reason" required maxLength={256} />
      </label>
      {error && <p role="alert">{error}</p>}
    </>
  )
  return (
    <Dialog
      open
      onOpenChange={open => {
        if (!open && !busy) close()
      }}
    >
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
        </DialogHeader>
        {review ? (
          <ReviewForm
            session={session}
            scope={`${OpTokenScopes.platformCodeReviewPrefix}${decision.request.id}:${action}`}
            send={send}
            title={title}
            disabled={busy}
          >
            {fields}
          </ReviewForm>
        ) : (
          <form
            className="grid gap-3"
            onSubmit={e => {
              e.preventDefault()
              void send(new FormData(e.currentTarget))
            }}
          >
            {fields}
            <Button type="submit" disabled={busy}>
              {title}
            </Button>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}
