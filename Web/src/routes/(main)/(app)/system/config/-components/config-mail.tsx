import * as React from 'react'

import { Eye, EyeOff } from 'lucide-react'
import { z } from 'zod'

import { RequiredMark } from '@/components/required-mark'
import { Field, FieldContent, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { InputGroupButton } from '@/components/ui/input-group'

import { SwitchField } from './switch-field'
import { TextField } from './text-field'
import { useForm } from '@tanstack/react-form'
import type { OptionMap } from './use-option-form'

const nonBlank = (message: string) => z.string().trim().min(1, message)

const port = (emptyMessage: string, invalidMessage: string) =>
  z.string().superRefine((value, ctx) => {
    const text = value.trim()
    if (!text) {
      ctx.addIssue({ code: 'custom', message: emptyMessage })
      return
    }
    if (!/^\d+$/.test(text)) {
      ctx.addIssue({ code: 'custom', message: invalidMessage })
    }
  })

const schema = z.object({
  MAIL_PROTOCOL: z.string(),
  MAIL_HOST: nonBlank('请输入邮件服务器地址'),
  MAIL_PORT: port('请输入服务器端口', '服务器端口只能包含数字'),
  MAIL_USERNAME: nonBlank('请输入发件人邮箱地址'),
  MAIL_PASSWORD: nonBlank('请输入邮箱服务密码或授权码'),
  MAIL_SSL_ENABLED: z.number().int().min(0).max(1),
  MAIL_SSL_PORT: port('请输入 SSL 端口', 'SSL 端口只能包含数字')
})

type MailFormState = z.infer<typeof schema>

function toForm(optionMap: OptionMap): MailFormState {
  return {
    MAIL_PROTOCOL: optionMap.MAIL_PROTOCOL?.value || 'smtp',
    MAIL_HOST: optionMap.MAIL_HOST?.value || '',
    MAIL_PORT: optionMap.MAIL_PORT?.value || '465',
    MAIL_USERNAME: optionMap.MAIL_USERNAME?.value || '',
    MAIL_PASSWORD: optionMap.MAIL_PASSWORD?.value || '',
    MAIL_SSL_ENABLED: Number.parseInt(optionMap.MAIL_SSL_ENABLED?.value || '1', 10),
    MAIL_SSL_PORT: optionMap.MAIL_SSL_PORT?.value || '465'
  }
}

const isRequired = (field: keyof MailFormState) => !schema.shape[field].safeParse('').success

const mailLabels: Record<keyof MailFormState, string> = {
  MAIL_PROTOCOL: '邮件协议',
  MAIL_HOST: '邮件服务器',
  MAIL_PORT: '服务器端口',
  MAIL_USERNAME: '发件账号',
  MAIL_PASSWORD: '授权码',
  MAIL_SSL_ENABLED: '启用 SSL',
  MAIL_SSL_PORT: 'SSL 端口'
}

export function ConfigMail() {
  const [showPassword, setShowPassword] = React.useState(false)
  const form = useForm({ defaultValues: toForm({}) })
  const optionMap = Object.fromEntries(Object.entries(mailLabels).map(([key, name]) => [key, { name }])) as OptionMap
  const isEdit = false
  return (
    <form onSubmit={event => event.preventDefault()} className="flex flex-col gap-6">
      <header className="border-b pb-4">
        <h2 className="font-heading text-base font-semibold">邮件服务配置</h2>
        <p className="text-sm text-muted-foreground">配置系统用于发送通知、验证码及报警邮件的 SMTP 邮箱服务</p>
      </header>
      <div className="flex flex-col gap-6">
        <div className="grid grid-cols-1 items-start gap-6 sm:grid-cols-2">
          <form.Field name="MAIL_PROTOCOL" validators={{ onSubmit: schema.shape.MAIL_PROTOCOL }}>
            {field => (
              <Field>
                <FieldContent>
                  <FieldLabel>
                    {optionMap.MAIL_PROTOCOL?.name}
                    {isRequired('MAIL_PROTOCOL') && <RequiredMark />}
                  </FieldLabel>
                  <FieldDescription>{optionMap.MAIL_PROTOCOL?.description}</FieldDescription>
                </FieldContent>
                <Input value={field.state.value.toUpperCase()} disabled />
              </Field>
            )}
          </form.Field>

          <form.Field name="MAIL_HOST" validators={{ onSubmit: schema.shape.MAIL_HOST }}>
            {field => (
              <TextField
                field={field}
                label={optionMap.MAIL_HOST?.name}
                description={optionMap.MAIL_HOST?.description}
                placeholder="请输入邮件服务器地址"
                required={isRequired('MAIL_HOST')}
                disabled={!isEdit}
              />
            )}
          </form.Field>

          <form.Field name="MAIL_PORT" validators={{ onSubmit: schema.shape.MAIL_PORT }}>
            {field => (
              <TextField
                field={field}
                label={optionMap.MAIL_PORT?.name}
                description={optionMap.MAIL_PORT?.description}
                placeholder="请输入服务器端口"
                type="number"
                min={0}
                required={isRequired('MAIL_PORT')}
                disabled={!isEdit}
              />
            )}
          </form.Field>

          <form.Field name="MAIL_USERNAME" validators={{ onSubmit: schema.shape.MAIL_USERNAME }}>
            {field => (
              <TextField
                field={field}
                label={optionMap.MAIL_USERNAME?.name}
                description={optionMap.MAIL_USERNAME?.description}
                placeholder="请输入发件人邮箱地址"
                required={isRequired('MAIL_USERNAME')}
                disabled={!isEdit}
              />
            )}
          </form.Field>

          <form.Field name="MAIL_PASSWORD" validators={{ onSubmit: schema.shape.MAIL_PASSWORD }}>
            {field => (
              <TextField
                field={field}
                label={optionMap.MAIL_PASSWORD?.name}
                description={optionMap.MAIL_PASSWORD?.description}
                placeholder="请输入邮箱授权码"
                type={showPassword ? 'text' : 'password'}
                required={isRequired('MAIL_PASSWORD')}
                disabled={!isEdit}
                addonEnd={
                  <InputGroupButton size="icon-xs" onClick={() => setShowPassword(prev => !prev)} tabIndex={-1}>
                    {showPassword ? <EyeOff /> : <Eye />}
                  </InputGroupButton>
                }
              />
            )}
          </form.Field>

          <form.Subscribe selector={state => state.values.MAIL_SSL_ENABLED === 1}>
            {sslEnabled =>
              sslEnabled && (
                <form.Field name="MAIL_SSL_PORT" validators={{ onSubmit: schema.shape.MAIL_SSL_PORT }}>
                  {field => (
                    <TextField
                      field={field}
                      label={optionMap.MAIL_SSL_PORT?.name}
                      description={optionMap.MAIL_SSL_PORT?.description}
                      placeholder="请输入 SSL 服务器端口"
                      type="number"
                      min={0}
                      required={isRequired('MAIL_SSL_PORT')}
                      disabled={!isEdit}
                    />
                  )}
                </form.Field>
              )
            }
          </form.Subscribe>
        </div>

        <form.Field name="MAIL_SSL_ENABLED" validators={{ onSubmit: schema.shape.MAIL_SSL_ENABLED }}>
          {field => (
            <SwitchField
              field={field}
              label={optionMap.MAIL_SSL_ENABLED?.name}
              description={optionMap.MAIL_SSL_ENABLED?.description}
              disabled={!isEdit}
            />
          )}
        </form.Field>
      </div>
    </form>
  )
}
