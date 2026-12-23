import { OpTokenScopes } from '@/security/op-token-scopes'
import { useRef, useState, type FormEvent } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'

import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { operationAuthorization } from '@/components/platform-verification'
import { EntityDrawer } from '@/components/entity-drawer'
import { Input } from '@/components/ui/input'
import type { CatalogFeature } from '@/components/feature-access-tree'
import { PlatformPackagePicker } from '@/components/platform-package-picker'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'

export type EditablePackage = { id: string; code: string; name: string; revision: string; features: CatalogFeature[] }

type EntryProps = ({ kind: 'tenants'; editing?: never } | { kind: 'packages'; editing?: EditablePackage }) & {
  close: () => void
}

export function CreatePlatformEntryDialog({ kind, close, editing }: EntryProps) {
  const tenant = kind === 'tenants'
  const title = editing ? '编辑套餐' : tenant ? '开通租户' : '新增套餐'
  const [session] = useState(getSessionId)
  const [packageId, setPackageId] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const submitting = useRef(false)
  const client = useQueryClient()
  const featureOptions = useQuery({
    enabled: !tenant,
    queryKey: ['platform', session, 'package-features'],
    queryFn: ({ signal }) => http.get<CatalogFeature[]>('/platform/packages/features', { signal })
  })
  const verification = operationAuthorization(session)
  const { ready } = verification
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (submitting.current || (tenant ? !packageId : !featureOptions.isSuccess) || !ready) return
    submitting.current = true
    setBusy(true)
    setError('')
    const form = event.currentTarget
    const fields = new FormData(form)
    const value = (key: string) => String(fields.get(key) ?? '')
    try {
      const authorizationToken = await verification.authorize(
        editing
          ? OpTokenScopes.platformPackageUpdate
          : tenant
            ? OpTokenScopes.platformTenantCreate
            : OpTokenScopes.platformPackageCreate
      )
      const fieldsToSave = {
        name: value('name'),
        ...(tenant
          ? { username: value('username'), password: value('password'), packageId }
          : { features: fields.getAll('features').map(String) }),
        opToken: authorizationToken
      }
      const options = { silent: true, skipAuthRefresh: true }
      if (editing) {
        await http.put(
          `/platform/packages/${editing.id}`,
          { ...fieldsToSave, revision: editing.revision, reason: value('reason') },
          options
        )
        void client.invalidateQueries({ queryKey: ['platform', session, 'tenants'] })
      } else {
        await http.post(`/platform/${kind}`, { ...fieldsToSave, code: value('code') }, options)
      }
      if (session !== getSessionId()) return
      form.reset()
      void client.invalidateQueries({ queryKey: ['platform', session, kind] })
      void client.invalidateQueries({ queryKey: ['dashboard-overview', session] })
      close()
    } catch (cause) {
      if (session !== getSessionId()) return
      setError(cause instanceof Error ? cause.message : `${title}失败`)
      const input = form.elements.namedItem('password')
      if (input instanceof HTMLInputElement) input.value = ''
    } finally {
      submitting.current = false
      setBusy(false)
    }
  }
  const formBody = (
    <form onSubmit={submit} className="grid gap-3">
      <fieldset disabled={busy} className="grid gap-3">
        <label>
          {tenant ? '租户名称' : '套餐名称'}
          <Input name="name" defaultValue={editing?.name} required maxLength={128} />
        </label>
        <label>
          {tenant ? '租户代码' : '套餐代码'}
          <Input
            name="code"
            defaultValue={editing?.code}
            readOnly={Boolean(editing)}
            required
            pattern={tenant ? '[A-Za-z][A-Za-z0-9_\\-]{0,47}' : '[a-z][a-z0-9_\\-]{0,47}'}
            maxLength={48}
          />
        </label>
        {tenant ? (
          <>
            <PlatformPackagePicker session={session} packageId={packageId} setPackageId={setPackageId} />
            <label>
              租户管理员账号
              <Input name="username" autoComplete="off" required maxLength={128} />
            </label>
            <label>
              租户管理员初始密码
              <Input
                type="password"
                name="password"
                autoComplete="new-password"
                required
                minLength={8}
                maxLength={256}
              />
            </label>
          </>
        ) : (
          <fieldset className="grid gap-2">
            <legend>可用功能</legend>
            <p className="text-sm text-muted-foreground">仅授予勾选的功能。未勾选任何功能时，租户没有业务权限。</p>
            {featureOptions.isPending && <p>加载功能目录中…</p>}
            {featureOptions.isError && (
              <Button type="button" variant="outline" onClick={() => void featureOptions.refetch()}>
                重新加载功能目录
              </Button>
            )}
            <div className="grid max-h-48 gap-1 overflow-y-auto sm:grid-cols-2">
              {featureOptions.data?.map(feature => (
                <label key={feature.key} className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    name="features"
                    value={feature.key}
                    defaultChecked={editing?.features.some(item => item.key === feature.key)}
                  />
                  {feature.name}
                </label>
              ))}
            </div>
          </fieldset>
        )}
        {editing && (
          <label>
            变更原因
            <Input name="reason" required maxLength={256} />
          </label>
        )}

        {error && <p role="alert">{error}</p>}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={close}>
            取消
          </Button>
          <Button type="submit" disabled={(tenant ? !packageId : !featureOptions.isSuccess) || !ready}>
            {title}
          </Button>
        </div>
      </fieldset>
    </form>
  )
  if (editing)
    return (
      <EntityDrawer
        open
        onClose={close}
        title={title}
        closeDisabled={busy}
        width={40}
        description="变更功能会使使用此套餐的租户重新登录。仅修改名称不影响会话。"
      >
        <div className="min-h-0 flex-1 overflow-y-auto p-4">{formBody}</div>
      </EntityDrawer>
    )
  return (
    <Dialog
      open
      onOpenChange={open => {
        if (!open && !submitting.current) close()
      }}
    >
      <DialogContent className="max-h-[90dvh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
        </DialogHeader>
        {formBody}
      </DialogContent>
    </Dialog>
  )
}
