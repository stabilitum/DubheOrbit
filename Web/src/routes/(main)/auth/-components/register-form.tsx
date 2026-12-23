import { acceptsPassword, passwordRequirement } from '@/lib/password-policy'
import { useRef, useState, type FormEvent } from 'react'
import { useNavigate } from '@tanstack/react-router'

import { Button } from '@/components/ui/button'
import { Field, FieldGroup } from '@/components/ui/field'
import { captchaInputProps } from '@/lib/captcha-policy'
import { Input } from '@/components/ui/input'
import { useCaptcha } from '@/hooks/use-captcha'
import { getRegistrationCaptcha } from '@/lib/api/captcha'
import { toast } from '@/components/ui/toast'
import { useAuthStore } from '@/stores/auth/auth-provider'

import { GraphicCaptcha } from '@/components/graphic-captcha'

export function RegisterForm({ invitationCode }: { readonly invitationCode: string }) {
  const navigate = useNavigate()
  const register = useAuthStore(state => state.register)
  const { captcha, ready, isEnabled, isExpired, isLoading, refresh } = useCaptcha(getRegistrationCaptcha)
  const submitting = useRef(false)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const captchaInput = useRef<HTMLInputElement>(null)

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (submitting.current || !ready) return
    const form = event.currentTarget
    const fields = new FormData(form)
    const field = (name: string) => String(fields.get(name) ?? '')
    const username = field('username').trim()
    const password = field('password')
    const confirmPassword = field('confirmPassword')
    if (!username || !invitationCode) return setError('请填写用户名并检查邀请链接')
    if (!acceptsPassword(password)) return setError(passwordRequirement)
    if (password !== confirmPassword) return setError('两次输入的密码不一致')
    submitting.current = true
    setPending(true)
    setError('')
    try {
      const result = await register({
        username,
        invitationCode,
        password,
        confirmPassword,
        code: field('code').trim(),
        captchaId: captcha?.uuid || undefined
      })
      toast.add({ type: 'success', title: '注册成功，请登录', description: '租户 ID 为 ' + result.tenantCode })
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : '注册失败，请重试')
      const input = form.elements.namedItem('code')
      if (input instanceof HTMLInputElement) input.value = ''
      await refresh()
      submitting.current = false
      setPending(false)
      return
    }
    form.reset()
    await navigate({ to: '/auth/login', replace: true })
  }

  return (
    <form className="flex flex-col gap-4" onSubmit={submit}>
      <fieldset disabled={pending}>
        <FieldGroup className="gap-4">
          <Field>
            <label htmlFor="invite-user">用户名</label>
            <Input id="invite-user" name="username" required minLength={3} maxLength={32} autoComplete="username" />
          </Field>
          <Field>
            <label htmlFor="invite-password">密码</label>
            <Input
              id="invite-password"
              name="password"
              type="password"
              required
              maxLength={256}
              autoComplete="new-password"
            />
          </Field>
          <Field>
            <label htmlFor="invite-confirm">确认密码</label>
            <Input
              id="invite-confirm"
              name="confirmPassword"
              type="password"
              required
              maxLength={256}
              autoComplete="new-password"
            />
          </Field>
          {isEnabled && (
            <Field>
              <label htmlFor="invite-captcha">验证码</label>
              <div className="flex gap-2">
                <Input
                  className="flex-1"
                  {...captchaInputProps(captcha?.length)}
                  ref={captchaInput}
                  id="invite-captcha"
                  name="code"
                  required
                  autoComplete="off"
                />
                <GraphicCaptcha
                  img={captcha?.img}
                  isExpired={isExpired}
                  isLoading={isLoading}
                  onRefresh={() => {
                    if (captchaInput.current) captchaInput.current.value = ''
                    void refresh()
                  }}
                />
              </div>
            </Field>
          )}
        </FieldGroup>
      </fieldset>
      {error && (
        <p role="alert" className="text-sm text-destructive">
          {error}
        </p>
      )}
      <Button type="submit" disabled={pending || !ready}>
        {pending ? '正在注册…' : '注册并返回登录'}
      </Button>
    </form>
  )
}
