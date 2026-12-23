import { LoadingState } from '@/components/loading-state'
import { useRef, useState, type FormEvent } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'

import { UserResetPasswordDialog } from '@/routes/(main)/(app)/system/user/-components/user-reset-password-dialog'
import { assignDirectoryRoles, deleteDirectoryUser, type GrantChoice } from '@/lib/api/user-directory'
import { DeleteConfirmDialog } from '@/components/delete-confirm-dialog'
import { QueryState } from '@/components/query-state'
import type { UserAction } from '@/routes/(main)/(app)/system/user/-components/user-columns'
import { DetailField, DetailGrid } from '@/components/detail-field'
import { Input } from '@/components/ui/input'
import { Button } from '@/components/ui/button'
import { ContactFields, GrantPicker } from '@/components/user-editor-fields'
import { getDirectoryUser, saveDirectoryUserContacts, setDirectoryUserStatus } from '@/lib/api/user-directory'
import { getSessionId } from '@/lib/auth-session'

export function UserContactProperties({
  id,
  session,
  initialAction
}: {
  id: string
  session: string
  initialAction?: UserAction
}) {
  const [action, choose] = useState<'password' | 'delete' | null>(
    initialAction === 'resetPassword' ? 'password' : initialAction === 'delete' ? 'delete' : null
  )
  const detail = useQuery({
    queryKey: ['tenant-user-detail', session, id],
    staleTime: 0,
    refetchOnMount: 'always',
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => getDirectoryUser(id, signal)
  })
  if (detail.isError) return <QueryState state="error" onRetry={() => void detail.refetch()} />
  if (!detail.data) return <LoadingState label="正在读取用户…" />
  const user = detail.data
  return (
    <div className="grid min-h-0 content-start gap-4 overflow-y-auto p-5">
      <DetailGrid>
        <DetailField label="ID">{user.id}</DetailField>
        <DetailField label="用户名">{user.username}</DetailField>
        <DetailField label="昵称">{user.nickname || '—'}</DetailField>
        <DetailField label="所属部门">{user.groups.join('、')}</DetailField>
        <DetailField label="状态">{user.status ? '启用' : '停用'}</DetailField>
        <DetailField label="邮箱">{user.email || '—'}</DetailField>
        <DetailField label="电话">{user.phone || '—'}</DetailField>
        <DetailField label="创建时间">{new Date(user.createdAt).toLocaleString()}</DetailField>
      </DetailGrid>
      {user.canChangeStatus && (
        <StatusAction id={id} session={session} enabled={user.status} username={user.username} />
      )}
      {user.roleAssignment && (
        <RoleAssignment
          id={id}
          session={session}
          groupId={user.roleAssignment.groupId}
          roles={user.roleAssignment.roles}
          initiallyOpen={initialAction === 'assignRoles'}
        />
      )}
      {user.canResetPassword && (
        <Button variant="outline" onClick={() => choose('password')}>
          重置密码
        </Button>
      )}
      {user.canDelete && (
        <Button variant="destructive" onClick={() => choose('delete')}>
          删除用户
        </Button>
      )}
      {action === 'password' && user.canResetPassword && (
        <UserResetPasswordDialog
          user={{ id, username: user.username, nickname: '' }}
          open
          onClose={() => choose(null)}
        />
      )}
      {action === 'delete' && user.canDelete && (
        <DeleteConfirmDialog
          open
          onClose={() => choose(null)}
          title="删除用户"
          description={`确定删除用户「${user.username}」？`}
          action={() => deleteDirectoryUser(id, session)}
          invalidateKeys={[
            ['tenant-users', session],
            ['department-members', session]
          ]}
        />
      )}
      {user.editable && (
        <ContactEditor
          initiallyOpen={initialAction === 'edit'}
          id={id}
          session={session}
          nickname={user.nickname ?? ''}
          email={user.email ?? ''}
          phone={user.phone ?? ''}
        />
      )}
    </div>
  )
}

function RoleAssignment({
  id,
  session,
  groupId,
  roles,
  initiallyOpen
}: {
  id: string
  session: string
  groupId: string
  roles: GrantChoice[]
  initiallyOpen?: boolean
}) {
  const cache = useQueryClient()
  const [draft, edit] = useState<GrantChoice[] | null>(initiallyOpen ? roles : null)
  const [before, baseline] = useState<string[]>(initiallyOpen ? roles.map(r => r.id) : [])
  const [busy, setBusy] = useState(false)
  const [error, showError] = useState('')
  if (!draft)
    return (
      <Button
        variant="outline"
        onClick={() => {
          baseline(roles.map(r => r.id))
          edit(roles)
          showError('')
        }}
      >
        分配角色
      </Button>
    )
  return (
    <form
      className="grid gap-3"
      onSubmit={async e => {
        e.preventDefault()
        if (busy) return
        setBusy(true)
        try {
          await assignDirectoryRoles(
            id,
            session,
            groupId,
            before,
            draft.map(r => r.id)
          )
          if (getSessionId() !== session) return
          edit(null)
          await Promise.all(
            ['tenant-user-detail', 'tenant-users', 'tenant-roles'].map(k =>
              cache.invalidateQueries({ queryKey: [k, session] })
            )
          )
        } catch (e) {
          showError(e instanceof Error ? e.message : '角色分配失败')
        } finally {
          setBusy(false)
        }
      }}
    >
      <GrantPicker kind="role" session={session} groupId={groupId} selected={draft} change={edit} />
      {error && <p role="alert">{error}</p>}
      <div className="flex gap-2">
        <Button type="submit" disabled={busy}>
          保存角色
        </Button>
        <Button type="button" variant="outline" disabled={busy} onClick={() => edit(null)}>
          取消
        </Button>
      </div>
    </form>
  )
}

function StatusAction({
  id,
  session,
  enabled,
  username
}: {
  id: string
  session: string
  enabled: boolean
  username: string
}) {
  const [open, setOpen] = useState(false)
  const label = enabled ? '停用' : '启用'
  return (
    <>
      <Button variant="outline" onClick={() => setOpen(true)}>
        {label}用户
      </Button>
      <DeleteConfirmDialog
        open={open}
        onClose={() => setOpen(false)}
        title={`${label}用户 ${username}`}
        confirmLabel={label}
        description={enabled ? '停用后该用户不能继续使用当前登录身份。' : '启用后该用户可以按原有授权重新登录。'}
        pendingLabel={`${label}中`}
        successMessage={`已${label}用户`}
        errorMessage={`${label}失败`}
        action={() => setDirectoryUserStatus(id, !enabled, session)}
        invalidateKeys={[
          ['tenant-user-detail', session, id],
          ['tenant-users', session],
          ['department-members', session]
        ]}
      />
    </>
  )
}

function ContactEditor({
  id,
  session,
  email,
  phone,
  nickname,
  initiallyOpen
}: {
  id: string
  session: string
  email: string
  phone: string
  nickname: string
  initiallyOpen?: boolean
}) {
  const cache = useQueryClient()
  const lock = useRef(false)
  const [before, edit] = useState<{ email: string; phone: string; nickname: string } | null>(
    initiallyOpen ? { email, phone, nickname } : null
  )
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!before || lock.current) return
    const values = new FormData(event.currentTarget)
    const after = {
      nickname: String(values.get('nickname') ?? '').trim(),
      email: String(values.get('email') ?? ''),
      phone: String(values.get('phone') ?? '')
    }
    lock.current = true
    setBusy(true)
    setError('')
    try {
      await saveDirectoryUserContacts(id, before, after, session)
      if (session !== getSessionId()) return
      edit(null)
      void cache.invalidateQueries({ queryKey: ['tenant-users', session] })
      await cache.invalidateQueries({ queryKey: ['tenant-user-detail', session, id] })
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : '保存联系方式失败')
    } finally {
      lock.current = false
      setBusy(false)
    }
  }
  if (!before)
    return (
      <Button
        onClick={() => {
          setError('')
          edit({ email, phone, nickname })
        }}
      >
        编辑联系方式
      </Button>
    )
  return (
    <form className="grid gap-3" onSubmit={submit}>
      <label>
        昵称
        <Input name="nickname" maxLength={64} defaultValue={before.nickname} />
      </label>
      <ContactFields email={before.email} phone={before.phone} />
      {error && <p role="alert">{error}</p>}
      <div className="flex gap-2">
        <Button type="submit" disabled={busy}>
          保存
        </Button>
        <Button type="button" variant="outline" disabled={busy} onClick={() => edit(null)}>
          取消
        </Button>
      </div>
    </form>
  )
}
