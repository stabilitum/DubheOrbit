import { useRef, useState, type FormEvent } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'

import { Button } from '@/components/ui/button'
import { Field, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { toast } from '@/components/ui/toast'
import { getSessionStatus } from '@/lib/api/auth'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { acceptsPassword, passwordRequirement } from '@/lib/password-policy'

export function ScreenLockForm({ session }: { session: string }) {
  const cache = useQueryClient()
  const pending = useRef(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const queryKey = ['session-status', session]
  const status = useQuery({
    queryKey,
    queryFn: ({ signal }) => getSessionStatus(session, signal),
    retry: false
  })

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (pending.current || getSessionId() !== session) return
    const form = event.currentTarget
    const fields = new FormData(form)
    const currentPassword = String(fields.get('currentPassword') ?? '')
    const lockPassword = String(fields.get('lockPassword') ?? '')
    if (!acceptsPassword(lockPassword)) {
      setError(passwordRequirement)
      return
    }
    if (lockPassword !== fields.get('confirmLockPassword')) {
      setError('两次输入的锁屏密码不一致')
      return
    }
    pending.current = true
    setBusy(true)
    setError('')
    try {
      await http.post(
        '/auth/screen-lock-password',
        { currentPassword, lockPassword },
        {
          silent: true,
          skipAuthRefresh: true
        }
      )
      if (getSessionId() !== session) return
      form.reset()
      toast.add({ title: '锁屏密码已保存', type: 'success' })
      await cache.invalidateQueries({ queryKey })
    } catch (cause) {
      if (getSessionId() === session) setError(cause instanceof Error ? cause.message : '锁屏密码保存失败，请重试')
    } finally {
      pending.current = false
      if (getSessionId() === session) setBusy(false)
    }
  }

  return (
    <section aria-labelledby="screen-lock-title" className="max-w-md">
      <h2 id="screen-lock-title" className="font-heading text-base font-medium">
        锁屏密码
      </h2>
      <p className="mt-1 mb-4 text-sm text-muted-foreground">
        {status.data?.lockPasswordSet ? '已设置。修改时需验证登录密码。' : '设置后可使用锁屏密码返回当前会话。'}
      </p>
      <form onSubmit={save} className="flex flex-col gap-4">
        <fieldset disabled={busy}>
          <FieldGroup className="gap-4">
            <Field className="gap-1.5">
              <FieldLabel htmlFor="screen-lock-current">当前登录密码</FieldLabel>
              <Input
                id="screen-lock-current"
                name="currentPassword"
                type="password"
                autoComplete="current-password"
                required
              />
            </Field>
            <Field className="gap-1.5">
              <FieldLabel htmlFor="screen-lock-new">新锁屏密码</FieldLabel>
              <Input id="screen-lock-new" name="lockPassword" type="password" autoComplete="new-password" required />
            </Field>
            <Field className="gap-1.5">
              <FieldLabel htmlFor="screen-lock-confirm">确认锁屏密码</FieldLabel>
              <Input
                id="screen-lock-confirm"
                name="confirmLockPassword"
                type="password"
                autoComplete="new-password"
                required
              />
            </Field>
          </FieldGroup>
        </fieldset>
        {error && (
          <p role="alert" className="text-sm text-destructive">
            {error}
          </p>
        )}
        <Button className="self-start" type="submit" disabled={busy}>
          {busy ? '保存中…' : '保存锁屏密码'}
        </Button>
      </form>
    </section>
  )
}
