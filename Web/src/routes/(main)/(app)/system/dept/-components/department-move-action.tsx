import { useRef, useState, type FormEvent } from 'react'
import { useQuery } from '@tanstack/react-query'
import { EntityDrawer } from '@/components/entity-drawer'
import { ParentTreeSelect } from '@/components/parent-tree-select'
import { operationAuthorization } from '@/components/platform-verification'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import type { DeptResp } from '@/lib/api/dept'
import { getSessionId } from '@/lib/auth-session'
import { toDeptNodeData } from '@/lib/dept-tree'
import { http } from '@/lib/http'
import { sha256Hex } from '@/lib/sha256-hex'
import { OpTokenScopes } from '@/security/op-token-scopes'
import type { TenantDirectoryEntry } from '../../../tenant/management/-components/tenant-detail-drawer'

export function DepartmentMoveAction({
  tenant,
  dept,
  tree,
  session,
  saved
}: {
  tenant?: TenantDirectoryEntry
  dept: DeptResp
  tree: DeptResp[]
  session: string
  saved: () => void
}) {
  const [target, setTarget] = useState<{ before: string; epoch: string } | null>(null)
  const options = useQuery({
    queryKey: ['department-move-targets', session, dept.id],
    queryFn: ({ signal }) =>
      http.get<string[]>(`/usage/user-groups/${encodeURIComponent(dept.id)}/move`, { signal, silent: true }),
    enabled: !tenant,
    retry: false
  })
  if (!tenant && (!options.isSuccess || !options.data.length)) return null
  return (
    <>
      <Button
        variant="outline"
        onClick={() => setTarget({ before: String(dept.parentId), epoch: tenant?.sessionEpoch ?? '' })}
      >
        移动部门
      </Button>
      {target && (
        <MoveForm
          tenant={tenant}
          dept={dept}
          tree={tree}
          session={session}
          allowed={tenant ? undefined : options.data}
          initial={target}
          close={() => setTarget(null)}
          saved={() => {
            setTarget(null)
            saved()
          }}
        />
      )}
    </>
  )
}

function MoveForm({
  tenant,
  dept,
  tree,
  session,
  initial,
  allowed,
  close,
  saved
}: {
  tenant?: TenantDirectoryEntry
  dept: DeptResp
  tree: DeptResp[]
  session: string
  allowed?: string[]
  initial: { before: string; epoch: string }
  close: () => void
  saved: () => void
}) {
  const [parent, setParent] = useState<string | number | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const pending = useRef(false)
  const verification = operationAuthorization(session)
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!parent || pending.current || !verification.ready) return
    const form = event.currentTarget,
      fields = new FormData(form)
    pending.current = true
    setBusy(true)
    setError('')
    try {
      const scope = tenant
        ? OpTokenScopes.platformDepartmentMovePrefix +
          (await sha256Hex([tenant.code.toLowerCase(), dept.id, initial.before, parent].join('\0')))
        : `${OpTokenScopes.tenantDepartmentMovePrefix}${dept.id}:${parent}`
      const opToken = await verification.authorize(scope)
      await http.post(
        tenant
          ? `/platform/tenants/${encodeURIComponent(tenant.code)}/departments/${encodeURIComponent(dept.id)}/move`
          : `/usage/user-groups/${encodeURIComponent(dept.id)}/move`,
        {
          beforeParentId: initial.before,
          parentId: String(parent),
          ...(tenant ? { sessionEpoch: initial.epoch } : {}),
          reason: fields.get('reason'),
          opToken
        },
        { silent: true }
      )
      if (getSessionId() === session) saved()
    } catch (e) {
      setError(e instanceof Error ? e.message : '部门移动失败')
    } finally {
      pending.current = false
      setBusy(false)
    }
  }
  return (
    <EntityDrawer
      open
      title="移动部门"
      description={tenant ? `${tenant.name}（${tenant.code}） · ${dept.name}` : dept.name}
      onClose={close}
      closeDisabled={busy}
    >
      <form className="overflow-y-auto p-4" onSubmit={submit}>
        <fieldset disabled={busy} className="grid gap-4">
          <p>下属部门将一起移动，成员和角色按新的部门树计算权限。该公司用户需要重新登录。</p>
          <ParentTreeSelect
            data={tree}
            currentId={dept.id}
            toNodeData={(nodes, excluded) => {
              const blocked = new Set(excluded)
              blocked.add(initial.before)
              function visit(items: DeptResp[]) {
                for (const item of items) {
                  if (tenant ? !item.canCreateChild : !allowed?.includes(String(item.id))) blocked.add(String(item.id))
                  visit(item.children ?? [])
                }
              }
              visit(nodes)
              return toDeptNodeData(nodes, blocked)
            }}
            value={parent}
            onChange={setParent}
            disabled={busy}
            placeholder="选择新上级部门"
            searchPlaceholder="搜索部门"
            emptyText="暂无可选部门"
          />
          <label>
            移动原因
            <Input name="reason" maxLength={256} required />
          </label>

          {error && (
            <p role="alert" className="text-destructive">
              {error}
            </p>
          )}
          <Button type="submit" disabled={!parent || !verification.ready}>
            确认移动
          </Button>
        </fieldset>
      </form>
    </EntityDrawer>
  )
}
