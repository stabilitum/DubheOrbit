import { useRef, useState, type FormEvent } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { PlatformPackagePicker } from '@/components/platform-package-picker'
import { EntityDrawer } from '@/components/entity-drawer'
import { operationAuthorization } from '@/components/platform-verification'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { toast } from '@/components/ui/toast'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { OpTokenScopes } from '@/security/op-token-scopes'

type Customer = { name: string; code: string; assignmentRevision: string; sessionEpoch: string }
type Mode = 'transfer' | 'package'
export function CustomerTransfer({ customer, mode = 'transfer' }: { customer: Customer; mode?: Mode }) {
  const revision = `${customer.assignmentRevision}:${customer.sessionEpoch}`
  const [openedRevision, setOpenedRevision] = useState<string | null>(null)
  const session = getSessionId()
  if (!session) return null
  return (
    <>
      <Button size="sm" variant="outline" onClick={() => setOpenedRevision(revision)}>
        {mode === 'transfer' ? '转交客户' : '切换套餐'}
      </Button>
      {openedRevision === revision && (
        <TransferEditor
          key={`${session}:${customer.code}:${revision}`}
          mode={mode}
          customer={customer}
          session={session}
          close={() => setOpenedRevision(null)}
        />
      )}
    </>
  )
}
function TransferEditor({
  customer,
  session,
  close,
  mode
}: {
  customer: Customer
  session: string
  close: () => void
  mode: Mode
}) {
  const changing = mode === 'package'
  const title = changing ? '切换套餐' : '转交客户'
  const [packageId, setPackageId] = useState('')
  const verification = operationAuthorization(session)
  const cache = useQueryClient()
  const pending = useRef(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    if (pending.current || !verification.ready || session !== getSessionId()) return
    const form = e.currentTarget
    const values = new FormData(form)
    pending.current = true
    setBusy(true)
    setError('')
    try {
      const opToken = await verification.authorize(
        changing
          ? `${OpTokenScopes.customerPackagePrefix}${customer.code.toLowerCase()}:${customer.assignmentRevision}:${customer.sessionEpoch}:${packageId}`
          : `${OpTokenScopes.customerTransferPrefix}${customer.code.toLowerCase()}:${customer.assignmentRevision}`
      )
      await http.post(
        `/tenant/customers/${encodeURIComponent(customer.code)}/${mode}`,
        {
          assignmentRevision: customer.assignmentRevision,
          ...(changing ? { packageId, sessionEpoch: customer.sessionEpoch } : { recipient: values.get('recipient') }),
          reason: values.get('reason'),
          opToken
        },
        { silent: true, skipAuthRefresh: true }
      )
      if (session === getSessionId()) {
        close()
        toast.add({ type: 'success', title: changing ? '客户套餐已切换' : '客户已转交' })
        void cache.invalidateQueries({ queryKey: ['platform', session, 'customers'] })
      }
    } catch (cause) {
      if (session !== getSessionId()) return
      setError(cause instanceof Error ? cause.message : `未能${title}`)
    } finally {
      pending.current = false
      setBusy(false)
    }
  }
  return (
    <EntityDrawer
      open
      title={title}
      badge={customer.name}
      closeDisabled={busy}
      canClose={() => !pending.current}
      onClose={close}
    >
      <form onSubmit={submit} className="p-4">
        <fieldset disabled={busy} className="grid gap-3">
          {changing ? (
            <PlatformPackagePicker
              customerCode={customer.code}
              session={session}
              packageId={packageId}
              setPackageId={setPackageId}
            />
          ) : (
            <>
              <label>
                接收人用户名
                <Input name="recipient" required maxLength={128} autoComplete="off" />
              </label>
              <p className="text-sm text-muted-foreground">
                客户将转到接收人的主部门；客户与该部门须在你的同一主管角色范围内。
              </p>
            </>
          )}
          <label>
            {changing ? '切换原因' : '转交原因'}
            <Input name="reason" required maxLength={256} />
          </label>

          {error && <p role="alert">{error}</p>}
          <Button type="submit" disabled={!verification.ready || (changing && !packageId)}>
            {changing ? '确认切换' : '确认转交'}
          </Button>
        </fieldset>
      </form>
    </EntityDrawer>
  )
}
