import * as React from 'react'

import { revalidateLogic, useForm, useSelector } from '@tanstack/react-form'
import { z } from 'zod'

import { Button } from '@/components/ui/button'
import { Field, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { toast } from '@/components/ui/toast'
import { useLogout } from '@/hooks/use-logout'
import { updatePassword } from '@/lib/api/profile'
import { getSessionId } from '@/lib/auth-session'
import { acceptsPassword, passwordRequirement } from '@/lib/password-policy'

const formSchema = z
  .object({
    oldPassword: z.string().min(1, { message: '请输入当前密码' }),
    newPassword: z.string().refine(acceptsPassword, { message: passwordRequirement }),
    confirmPassword: z.string().min(1, { message: '请再次输入新密码' })
  })
  .refine(values => values.newPassword === values.confirmPassword, {
    message: '两次输入的新密码不一致',
    path: ['confirmPassword']
  })

type PasswordFormValues = z.infer<typeof formSchema>

const EMPTY_FORM: PasswordFormValues = {
  oldPassword: '',
  newPassword: '',
  confirmPassword: ''
}

export function PasswordForm() {
  const endSession = useLogout()
  const formRef = React.useRef<HTMLFormElement>(null)

  const form = useForm({
    defaultValues: EMPTY_FORM,
    validationLogic: revalidateLogic(),
    validators: { onDynamic: formSchema },
    onSubmit: async ({ value }) => {
      const session = getSessionId()
      try {
        await updatePassword(value)
      } catch (error) {
        if (session !== getSessionId()) return
        toast.add({
          title: error instanceof Error ? error.message : '密码修改失败，请重试',
          type: 'error'
        })
        return
      }

      if (session !== getSessionId()) return
      form.reset({ ...EMPTY_FORM }, { keepDefaultValues: true })
      toast.add({ title: '密码已修改，请使用新密码重新登录', type: 'success' })
      // 改密已撤销服务端会话，避免登出请求作用到其他标签页的新身份。
      await endSession({ revokeOnServer: false })
    }
  })

  const isSubmitting = useSelector(form.store, state => state.isSubmitting)

  const submit = async () => {
    await form.validate('submit')
    await form.handleSubmit()

    // 校验失败时将键盘焦点移到第一个错误字段。
    requestAnimationFrame(() => {
      formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus()
    })
  }

  return (
    <form
      ref={formRef}
      noValidate
      className="flex flex-col gap-4"
      onSubmit={event => {
        event.preventDefault()
        void submit()
      }}
    >
      <FieldGroup className="gap-4">
        <form.Field name="oldPassword" validators={{ onDynamic: formSchema.shape.oldPassword }}>
          {field => {
            const invalid = field.state.meta.errors.length > 0

            return (
              <Field className="gap-1.5" data-invalid={invalid}>
                <FieldLabel htmlFor="password-current">当前密码</FieldLabel>
                <Input
                  id="password-current"
                  name="oldPassword"
                  type="password"
                  value={field.state.value}
                  onChange={event => field.handleChange(event.target.value)}
                  onBlur={field.handleBlur}
                  autoComplete="current-password"
                  disabled={isSubmitting}
                  aria-invalid={invalid}
                  aria-describedby={invalid ? `${field.name}-error` : undefined}
                />
                <FieldError id={`${field.name}-error`} errors={field.state.meta.errors} />
              </Field>
            )
          }}
        </form.Field>

        <form.Field name="newPassword" validators={{ onDynamic: formSchema.shape.newPassword }}>
          {field => {
            const invalid = field.state.meta.errors.length > 0

            return (
              <Field className="gap-1.5" data-invalid={invalid}>
                <FieldLabel htmlFor="password-new">新密码</FieldLabel>
                <Input
                  id="password-new"
                  name="newPassword"
                  type="password"
                  value={field.state.value}
                  onChange={event => field.handleChange(event.target.value)}
                  onBlur={field.handleBlur}
                  autoComplete="new-password"
                  disabled={isSubmitting}
                  aria-invalid={invalid}
                  aria-describedby={invalid ? `${field.name}-error` : undefined}
                />
                <FieldError id={`${field.name}-error`} errors={field.state.meta.errors} />
              </Field>
            )
          }}
        </form.Field>

        <form.Field name="confirmPassword" validators={{ onDynamic: formSchema.shape.confirmPassword }}>
          {field => {
            const invalid = field.state.meta.errors.length > 0

            return (
              <Field className="gap-1.5" data-invalid={invalid}>
                <FieldLabel htmlFor="password-confirm">确认新密码</FieldLabel>
                <Input
                  id="password-confirm"
                  name="confirmPassword"
                  type="password"
                  value={field.state.value}
                  onChange={event => field.handleChange(event.target.value)}
                  onBlur={field.handleBlur}
                  autoComplete="new-password"
                  disabled={isSubmitting}
                  aria-invalid={invalid}
                  aria-describedby={invalid ? `${field.name}-error` : undefined}
                />
                <FieldError id={`${field.name}-error`} errors={field.state.meta.errors} />
              </Field>
            )
          }}
        </form.Field>
      </FieldGroup>

      <Button className="self-start" type="submit" disabled={isSubmitting}>
        {isSubmitting ? '修改中…' : '修改密码'}
      </Button>
    </form>
  )
}
