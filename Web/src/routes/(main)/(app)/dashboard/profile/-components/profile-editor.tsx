import { useRef, useState } from 'react'

import { Check, LockKeyhole, Pencil, Undo2 } from 'lucide-react'

import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Field, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { toast } from '@/components/ui/toast'
import { useLogout } from '@/hooks/use-logout'
import { type SelfProfile, updateSelfProfile } from '@/lib/api/profile'
import { getSessionId } from '@/lib/auth-session'

export function ProfileEditor({
  profile,
  session,
  reload
}: {
  profile: SelfProfile
  session: string
  reload: () => Promise<unknown>
}) {
  const [draft, setDraft] = useState<Pick<SelfProfile, 'username' | 'nickname' | 'email' | 'phone'> | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const submitting = useRef(false)
  const logout = useLogout()
  const values = draft ?? profile

  return (
    <form
      aria-label="个人资料"
      className="flex min-w-0 flex-col gap-4"
      onSubmit={async event => {
        event.preventDefault()
        if (!draft || submitting.current || getSessionId() !== session) return
        submitting.current = true
        setBusy(true)
        setError('')
        try {
          await updateSelfProfile({ ...draft, email: draft.email || null, phone: draft.phone || null }, session)
          if (getSessionId() !== session) return
          if (draft.username !== profile.username) {
            await logout({ revokeOnServer: false })
            return
          }
          await reload()
          if (getSessionId() !== session) return
          setDraft(null)
          toast.add({ type: 'success', title: '个人资料已保存' })
        } catch (cause) {
          if (getSessionId() === session) setError(cause instanceof Error ? cause.message : '资料保存失败')
        } finally {
          submitting.current = false
          setBusy(false)
        }
      }}
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <h2 className="font-heading text-base font-medium">个人信息</h2>
          <Badge className="rounded-sm" variant="outline">
            <LockKeyhole data-icon="inline-start" />
            仅自己可见
          </Badge>
        </div>
        {draft ? (
          <div className="flex gap-2">
            <Button type="submit" size="sm" disabled={busy}>
              {busy ? <Spinner /> : <Check />}保存
            </Button>
            <Button
              type="button"
              size="sm"
              variant="ghost"
              disabled={busy}
              onClick={() => {
                setDraft(null)
                setError('')
              }}
            >
              <Undo2 />
              取消
            </Button>
          </div>
        ) : (
          <Button
            key="edit"
            size="sm"
            type="button"
            variant="outline"
            onClick={() => {
              const { username, nickname, email, phone } = profile
              setDraft({ username, nickname, email, phone })
            }}
          >
            <Pencil />
            编辑资料
          </Button>
        )}
      </div>
      <fieldset disabled={busy} className="grid grid-cols-1 items-start gap-4 sm:grid-cols-2">
        <Field>
          <FieldLabel htmlFor="profile-username">用户名</FieldLabel>
          <Input
            id="profile-username"
            value={values.username}
            readOnly={!draft}
            required
            autoComplete="username"
            pattern={values.username === profile.username ? undefined : '[A-Za-z0-9_]{3,20}'}
            title="3 至 20 位字母、数字或下划线"
            onChange={event => draft && setDraft({ ...draft, username: event.target.value })}
          />
          {values.username !== profile.username && (
            <p role="status" className="text-xs text-muted-foreground">
              更改登录名后，需要重新登录。
            </p>
          )}
        </Field>
        <Field>
          <FieldLabel htmlFor="profile-nickname">昵称</FieldLabel>
          <Input
            id="profile-nickname"
            value={values.nickname ?? ''}
            readOnly={!draft}
            autoComplete="nickname"
            maxLength={64}
            onChange={event => draft && setDraft({ ...draft, nickname: event.target.value })}
          />
        </Field>
        <Field>
          <FieldLabel htmlFor="profile-email">邮箱</FieldLabel>
          <Input
            id="profile-email"
            type="email"
            value={values.email ?? ''}
            readOnly={!draft}
            autoComplete="email"
            maxLength={255}
            onChange={event => draft && setDraft({ ...draft, email: event.target.value })}
          />
        </Field>
        <Field>
          <FieldLabel htmlFor="profile-phone">手机号</FieldLabel>
          <Input
            id="profile-phone"
            type="tel"
            value={values.phone ?? ''}
            readOnly={!draft}
            autoComplete="tel"
            pattern="1[3-9][0-9]{9}"
            onChange={event => draft && setDraft({ ...draft, phone: event.target.value })}
          />
        </Field>
      </fieldset>
      {error && (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      )}
    </form>
  )
}
