import { useRef, useState } from 'react'

import type { EditablePackage } from '@/components/create-platform-entry-dialog'
import { DeleteConfirmDialog } from '@/components/delete-confirm-dialog'
import { operationAuthorization } from '@/components/platform-verification'
import { Input } from '@/components/ui/input'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { OpTokenScopes } from '@/security/op-token-scopes'

export function PackageDeleteDialog({
  pkg,
  onCancel,
  onDeleted
}: {
  pkg: EditablePackage
  onCancel: () => void
  onDeleted: () => void
}) {
  const [session] = useState(getSessionId)
  const form = useRef<HTMLFormElement>(null)
  const verification = operationAuthorization(session)
  async function remove() {
    const node = form.current
    if (!node || !node.reportValidity()) throw new Error('请填写删除原因')
    const fields = new FormData(node)
    const opToken = await verification.authorize(
      `${OpTokenScopes.platformPackageDeletePrefix}${pkg.id}:${pkg.revision}`
    )
    await http.del(`/platform/packages/${pkg.id}`, {
      body: { revision: pkg.revision, reason: String(fields.get('reason') ?? ''), opToken },
      skipAuthRefresh: true,
      silent: true
    })
  }
  return (
    <DeleteConfirmDialog
      open
      title="删除套餐"
      description={`确定删除「${pkg.name}」？仍有租户绑定的套餐不能删除。`}
      disabled={!verification.ready}
      action={remove}
      onClose={onCancel}
      onSuccess={onDeleted}
      invalidateKeys={[
        ['platform', session, 'packages'],
        ['dashboard-overview', session]
      ]}
    >
      <form ref={form} onSubmit={event => event.preventDefault()} className="grid gap-3">
        <label>
          删除原因
          <Input name="reason" maxLength={256} required />
        </label>
      </form>
    </DeleteConfirmDialog>
  )
}
