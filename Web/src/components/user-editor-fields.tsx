import { useRef, useState, type FormEvent } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'

import { Button } from '@/components/ui/button'
import { TreeSelect } from '@/components/ui/tree-select'
import type { TreeNodeData } from '@/components/ui/tree'
import { DrawerFooter } from '@/components/ui/drawer'
import { Switch } from '@/components/ui/switch'
import { Field, FieldLabel } from '@/components/ui/field'
import { UserRoleSelect } from '@/routes/(main)/(app)/system/user/-components/user-role-select'
import { EntityDrawer } from '@/components/entity-drawer'
import { Input } from '@/components/ui/input'
import { QueryState } from '@/components/query-state'
import { createDirectoryUser, userCreationChoices, type ChoiceKind, type GrantChoice } from '@/lib/api/user-directory'
import { getSessionId } from '@/lib/auth-session'
import { IamPermissions } from '@/security/iam-permissions'
import { useAuthStore } from '@/stores/auth/auth-provider'

export function UserAccountFields() {
  return (
    <>
      <label>
        用户名
        <Input name="username" maxLength={128} autoComplete="off" required />
      </label>
      <label>
        初始密码
        <Input name="password" type="password" autoComplete="new-password" required />
      </label>
    </>
  )
}

export function ContactFields({ email = '', phone = '' }: { email?: string; phone?: string }) {
  return (
    <>
      <label>
        邮箱
        <Input type="email" name="email" maxLength={255} defaultValue={email} />
      </label>
      <label>
        电话
        <Input type="tel" name="phone" pattern="1[3-9][0-9]{9}" maxLength={11} defaultValue={phone} />
      </label>
    </>
  )
}

type Selection = GrantChoice[]

export const scopeLabels: Record<string, string> = {
  TENANT: '当前租户',
  DEPT: '当前部门',
  DEPT_SUBTREE: '当前部门及其下',
  SELF: '仅本人'
}
export function departmentNodes(items: { id: string; name: string; parentId?: string | null }[]) {
  const nodes = new Map<string, TreeNodeData>()
  for (const item of items) nodes.set(item.id, { id: item.id, label: item.name })
  const roots: TreeNodeData[] = []
  for (const item of items) {
    const node = nodes.get(item.id)!
    const parent = item.parentId && nodes.get(item.parentId)
    if (parent) {
      parent.children ??= []
      parent.children.push(node)
    } else roots.push(node)
  }
  return roots
}
function useChoices(session: string, kind: ChoiceKind, groupId?: string) {
  return useQuery({
    queryKey: ['user-creation', session, kind, groupId],
    enabled: kind === 'group' || !!groupId,
    queryFn: async ({ signal }) => {
      const options: Selection = []
      for (let page = 1; ; page++) {
        const batch = await userCreationChoices(kind, groupId, '', page, signal)
        options.push(...batch.list)
        if (!batch.more || !batch.list.length) return options
      }
    }
  })
}

export function GrantPicker({
  kind,
  session,
  groupId,
  selected,
  change
}: {
  kind: ChoiceKind
  session: string
  groupId?: string
  selected: Selection
  change: (items: Selection) => void
}) {
  const group = kind === 'group'
  const result = useChoices(session, kind, groupId)
  const items = result.data ?? []
  return (
    <Field>
      <FieldLabel>{group ? '所属部门' : '角色'}</FieldLabel>
      {group ? (
        <TreeSelect
          data={departmentNodes(items)}
          value={selected[0]?.id}
          loading={result.isPending}
          placeholder="请选择所属部门"
          searchPlaceholder="搜索所属部门"
          showPathInTrigger
          onChange={id => change(items.filter(item => item.id === id))}
        />
      ) : (
        <UserRoleSelect
          disabled={!groupId || !result.isSuccess}
          choices={items.map(item => ({
            value: item.id,
            label: [item.name, item.groupName, scopeLabels[item.scope ?? '']].filter(Boolean).join(' · ')
          }))}
          value={selected.map(item => item.id)}
          onChange={ids => change(items.filter(item => ids.includes(item.id)))}
        />
      )}
      {result.isError && <QueryState state="error" onRetry={() => void result.refetch()} />}
    </Field>
  )
}

export function UserEditorFields({ session, department }: { session: string; department?: string }) {
  const canCreate = useAuthStore(s =>
    Boolean(s.user?.tenantCode && !s.user.bootstrapAdmin && s.permissions.includes(IamPermissions.usageUserCreate))
  )
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const permit = useQuery({
    queryKey: ['user-creation-allowed', session, department],
    enabled: canCreate,
    queryFn: ({ signal }) => userCreationChoices('group', department, '', 1, signal)
  })
  if (!canCreate || !permit.data?.list.length || getSessionId() !== session) return null
  return (
    <>
      <Button onClick={() => setOpen(true)}>新增用户</Button>
      <EntityDrawer open={open} title="新增用户" width={36} onClose={() => setOpen(false)} closeDisabled={busy}>
        <NewUser
          key={department ?? session}
          session={session}
          initial={department ? permit.data.list[0] : undefined}
          busy={busy}
          setBusy={setBusy}
          close={() => setOpen(false)}
        />
      </EntityDrawer>
    </>
  )
}

function NewUser({
  session,
  initial,
  busy,
  setBusy,
  close
}: {
  session: string
  initial?: GrantChoice
  busy: boolean
  setBusy: (value: boolean) => void
  close: () => void
}) {
  const [groups, setGroups] = useState<Selection>(initial ? [initial] : [])
  const [roles, setRoles] = useState<Selection>([])
  const [error, setError] = useState('')
  const lock = useRef(false)
  const cache = useQueryClient()
  const [enabled, setEnabled] = useState(true)
  const groupId = groups[0]?.id
  const choices = useChoices(session, 'role', groupId)
  const allowedRoles = roles.filter(role => choices.data?.some(option => option.id === role.id))
  const invalid = choices.isSuccess && allowedRoles.length !== roles.length
  if (invalid) {
    setRoles(allowedRoles)
    setError('已移除新部门不可分配的角色')
  }
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!groupId || !choices.isSuccess || invalid || lock.current || getSessionId() !== session) return
    const data = new FormData(event.currentTarget)
    const field = (name: string) => String(data.get(name) ?? '')
    lock.current = true
    setBusy(true)
    setError('')
    try {
      await createDirectoryUser(
        {
          username: field('username'),
          nickname: field('nickname'),
          password: field('password'),
          email: field('email'),
          phone: field('phone'),
          enabled,
          groupId,
          roleIds: roles.map(r => r.id)
        },
        session
      )
      if (session !== getSessionId()) return
      close()
      for (const key of ['tenant-users', 'department-members', 'tenant-roles']) {
        void cache.invalidateQueries({ queryKey: [key, session] })
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : '创建用户失败')
    } finally {
      lock.current = false
      setBusy(false)
    }
  }
  return (
    <form className="flex min-h-0 flex-1 flex-col" onSubmit={submit}>
      <fieldset className="grid min-h-0 flex-1 content-start gap-4 overflow-y-auto p-4" disabled={busy}>
        <UserAccountFields />
        <label>
          昵称
          <Input name="nickname" maxLength={64} />
        </label>
        <ContactFields />
        {initial ? (
          <p>所属部门：{initial.name}</p>
        ) : (
          <GrantPicker
            kind="group"
            session={session}
            selected={groups}
            change={next => {
              setGroups(next)
              if (!next.length) setRoles([])
              setError('')
            }}
          />
        )}
        <GrantPicker
          kind="role"
          session={session}
          groupId={groupId}
          selected={roles}
          change={items => {
            setRoles(items)
            setError('')
          }}
        />
        <label className="flex items-center gap-2">
          <Switch checked={enabled} onCheckedChange={setEnabled} />
          启用账号
        </label>
        {error && <p role="alert">{error}</p>}
      </fieldset>
      <DrawerFooter>
        <Button type="button" variant="outline" disabled={busy} onClick={close}>
          取消
        </Button>
        <Button type="submit" disabled={!groupId || busy || !choices.isSuccess}>
          保存
        </Button>
      </DrawerFooter>
    </form>
  )
}
