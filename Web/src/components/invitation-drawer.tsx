import { useState, type FormEvent } from 'react'
import { useQuery } from '@tanstack/react-query'
import { EntityDrawer } from '@/components/entity-drawer'
import { DrawerFooter } from '@/components/ui/drawer'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { CopyButton } from '@/components/copy-button'
import { GrantPicker } from '@/components/user-editor-fields'
import type { GrantChoice } from '@/lib/api/user-directory'
import { silentOperationToken } from '@/lib/api/silent-operation'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { OpTokenScopes } from '@/security/op-token-scopes'
import { IamPermissions } from '@/security/iam-permissions'
import { usePermission } from '@/hooks/use-permission'

type Invitation = {
  id: string
  name: string
  targetGroupName: string
  usageCount: number
  usageLimit: number
  expiresAt: number
  status: string
}
const endpoint = '/usage/invitations'
export function InvitationDrawer({ session }: { session: string }) {
  const { hasPermission } = usePermission()
  const [open, setOpen] = useState(false)
  const view = hasPermission(IamPermissions.invitationView)
  const create = hasPermission(IamPermissions.invitationCreate) && hasPermission(IamPermissions.usageUserCreate)
  if (!view && !create) return null
  return (
    <>
      <Button variant="outline" onClick={() => setOpen(true)}>
        邀请用户
      </Button>
      {open && (
        <InvitationEditor
          session={session}
          view={view}
          create={create}
          revoke={hasPermission(IamPermissions.invitationRevoke)}
          close={() => setOpen(false)}
        />
      )}
    </>
  )
}
function InvitationEditor({
  session,
  view,
  create,
  revoke,
  close
}: {
  session: string
  view: boolean
  create: boolean
  revoke: boolean
  close: () => void
}) {
  const [groups, setGroups] = useState<GrantChoice[]>([])
  const [roles, setRoles] = useState<GrantChoice[]>([])
  const [link, setLink] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [expiry] = useState(() => {
    const next = new Date(Date.now() + 86400000)
    return new Date(next.getTime() - next.getTimezoneOffset() * 60000).toISOString().slice(0, 16)
  })
  const history = useQuery({
    queryKey: ['invitations', session],
    enabled: view,
    queryFn: ({ signal }) => http.get<Invitation[]>(endpoint, { signal })
  })
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const fields = new FormData(event.currentTarget)
    const expiresAt = new Date(String(fields.get('expires'))).getTime()
    if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) return setError('请选择未来的到期时间')
    await mutate({
      name: fields.get('name'),
      description: fields.get('description'),
      targetGroupId: groups[0]?.id,
      roleIds: roles.map(r => r.id),
      usageLimit: Number(fields.get('limit')),
      expiresAt
    })
  }
  async function mutate(action: string | Record<string, unknown>) {
    if (busy || session !== getSessionId()) return
    setBusy(true)
    setError('')
    try {
      const opToken = await silentOperationToken(
        typeof action === 'string' ? OpTokenScopes.usageInvitationStatusUpdate : OpTokenScopes.usageInvitationCreate,
        session
      )
      if (session !== getSessionId()) return
      if (typeof action === 'string') {
        await http.patch(endpoint + '/' + encodeURIComponent(action) + '/status', { status: 'revoked', opToken })
        setLink('')
      } else {
        const reply = await http.post<{ plainCode: string }>(endpoint, { ...action, opToken })
        setLink(location.origin + '/auth/login#invite=' + reply.plainCode)
      }
      if (view) await history.refetch()
    } catch (e) {
      setError(e instanceof Error ? e.message : '邀请操作失败')
    } finally {
      setBusy(false)
    }
  }
  return (
    <EntityDrawer title="邀请用户" open onClose={close} closeDisabled={busy} width={36}>
      <form onSubmit={submit} className="flex min-h-0 flex-1 flex-col">
        <div className="grid min-h-0 flex-1 content-start gap-4 overflow-y-auto p-4">
          {create && (
            <fieldset className="grid gap-4" disabled={busy}>
              <label>
                邀请名称
                <Input name="name" required maxLength={128} />
              </label>
              <GrantPicker
                session={session}
                kind="group"
                selected={groups}
                change={items => {
                  setGroups(items)
                  setRoles([])
                }}
              />
              <GrantPicker session={session} groupId={groups[0]?.id} kind="role" selected={roles} change={setRoles} />
              <label>
                可注册人数
                <Input name="limit" type="number" min={1} max={100000} defaultValue={1} required />
              </label>
              <label>
                到期时间
                <Input name="expires" type="datetime-local" defaultValue={expiry} required />
              </label>
              <label>
                备注
                <Textarea name="description" maxLength={256} />
              </label>
            </fieldset>
          )}
          {link && (
            <div className="grid gap-2 rounded-md border p-3">
              <p>请在关闭前复制链接，关闭后无法再次查看。</p>
              <div className="flex items-center gap-2">
                <Input aria-label="注册链接" value={link} readOnly />
                <CopyButton value={link} label="复制注册链接" />
              </div>
            </div>
          )}
          {error && <p role="alert">{error}</p>}
          {view && <h3 className="font-medium">我的邀请</h3>}
          {history.isError && (
            <Button type="button" onClick={() => void history.refetch()}>
              重试加载邀请
            </Button>
          )}
          {history.data?.map(row => {
            const state =
              row.status !== 'active'
                ? '已撤销'
                : row.usageCount >= row.usageLimit
                  ? '已用完'
                  : row.expiresAt <= Date.now()
                    ? '已过期'
                    : '有效'
            return (
              <div className="flex items-center justify-between gap-3 border-t pt-3" key={row.id}>
                <div className="min-w-0">
                  <p className="truncate">
                    {row.name} · {row.targetGroupName}
                  </p>
                  <p className="text-sm text-muted-foreground">
                    {row.usageCount}/{row.usageLimit} · {state} · {new Date(row.expiresAt).toLocaleString()}
                  </p>
                </div>
                {revoke && state === '有效' && (
                  <Button disabled={busy} type="button" variant="outline" onClick={() => void mutate(row.id)}>
                    撤销
                  </Button>
                )}
              </div>
            )
          })}
        </div>
        <DrawerFooter>
          <Button type="button" variant="outline" disabled={busy} onClick={close}>
            关闭
          </Button>
          {create && (
            <Button type="submit" disabled={busy || !groups.length || !roles.length}>
              生成注册链接
            </Button>
          )}
        </DrawerFooter>
      </form>
    </EntityDrawer>
  )
}
