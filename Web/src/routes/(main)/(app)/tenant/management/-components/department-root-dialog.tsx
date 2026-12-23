import { useRef, useState, type FormEvent } from 'react'
import { DepartmentCreateFields, readDepartmentFields } from '@/components/department-create-fields'
import { operationAuthorization } from '@/components/platform-verification'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { http } from '@/lib/http'
import { getSessionId } from '@/lib/auth-session'
import { OpTokenScopes } from '@/security/op-token-scopes'
import type { TenantDirectoryEntry } from './tenant-detail-drawer'

export function RootDepartmentDialog({
  tenant,
  parent,
  session,
  close,
  saved
}: {
  parent?: { id: string | number; name: string }
  tenant: TenantDirectoryEntry
  session: string
  close: () => void
  saved: (name: string) => void
}) {
  const title = '新增部门'
  const verification = operationAuthorization(session)
  const pending = useRef(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (pending.current || !verification.ready) return
    const form = event.currentTarget
    const fields = new FormData(form)
    pending.current = true
    setBusy(true)
    setError('')
    try {
      const opToken = await verification.authorize(
        parent
          ? `${OpTokenScopes.platformDepartmentChildPrefix}${tenant.code.toLowerCase()}:${parent.id}`
          : `${OpTokenScopes.platformDepartmentRootPrefix}${tenant.code.toLowerCase()}`
      )
      const values = readDepartmentFields(fields)
      await http.post(
        `/platform/tenants/${encodeURIComponent(tenant.code)}/${parent ? `departments/${encodeURIComponent(parent.id)}/children` : 'department-roots'}`,
        { ...values, sessionEpoch: tenant.sessionEpoch, reason: fields.get('reason'), opToken },
        { silent: true }
      )
      if (getSessionId() === session) saved(values.name)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : '创建部门失败')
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
      <DialogContent className="max-h-[90dvh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>
            所属租户：{tenant.name}（{tenant.code}）。{parent ? `上级部门：${parent.name}` : '顶级部门建立后不可删除。'}
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={submit}>
          <fieldset disabled={busy} className="grid gap-4">
            <DepartmentCreateFields />
            <label>
              创建原因
              <Input name="reason" required maxLength={256} />
            </label>

            {error && (
              <p role="alert" className="text-destructive">
                {error}
              </p>
            )}
            <DialogFooter>
              <Button type="button" variant="outline" onClick={close}>
                取消
              </Button>
              <Button type="submit" disabled={!verification.ready}>
                保存
              </Button>
            </DialogFooter>
          </fieldset>
        </form>
      </DialogContent>
    </Dialog>
  )
}
