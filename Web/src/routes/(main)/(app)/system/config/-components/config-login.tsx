import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Field, FieldContent, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Switch } from '@/components/ui/switch'
import { toast } from '@/components/ui/toast'
import { getSessionId } from '@/lib/auth-session'
import { http, reportError } from '@/lib/http'
import { silentOperationToken } from '@/lib/api/silent-operation'
import { OpTokenScopes } from '@/security/op-token-scopes'
import { ConfigPanelError, ConfigPanelSkeleton } from './config-panel-states'
import { ConfigPanelHeader } from './config-panel-header'
import { ConfigResetDialog } from './config-reset-dialog'

type LoginPolicy = { loginCaptchaEnabled: boolean; defaultLoginCaptchaEnabled: boolean }

export function ConfigLogin({ session }: { session: string | null }) {
  const client = useQueryClient()
  const key = ['login-policy', session]
  const endpoint = '/system/settings/customization'
  const query = useQuery({
    queryKey: key,
    enabled: !!session,
    queryFn: ({ signal }) => http.get<LoginPolicy>(endpoint, { signal })
  })
  const [draft, edit] = useState<boolean | null>(null)
  const [reset, confirm] = useState(false)
  const save = useMutation({
    mutationFn: async (enabled: boolean) => {
      const opToken = await silentOperationToken(OpTokenScopes.systemSettingsWrite, session)
      if (session !== getSessionId()) throw new Error('登录身份已变更')
      return http.post<LoginPolicy>(endpoint, { loginCaptchaEnabled: enabled, opToken }, { silent: true })
    },
    onSuccess: result => {
      if (session !== getSessionId()) return
      client.setQueryData(key, result)
      edit(null)
      confirm(false)
      toast.add({ title: '登录配置已保存', type: 'success' })
    },
    onError: error => reportError(error, '登录配置保存失败')
  })

  if (query.isError) return <ConfigPanelError onRetry={() => void query.refetch()} />
  if (!query.data) return <ConfigPanelSkeleton fields={1} />
  const policy = query.data
  return (
    <form
      className="flex flex-col gap-6"
      onSubmit={event => {
        event.preventDefault()
        if (draft !== null && !save.isPending) save.mutate(draft)
      }}
    >
      <ConfigPanelHeader
        title="登录配置"
        description="配置图形验证码与登录行为策略"
        canUpdate
        isEdit={draft !== null}
        isSubmitting={save.isPending}
        onEdit={() => edit(policy.loginCaptchaEnabled)}
        onResetDefault={() => confirm(true)}
        onResetForm={() => edit(policy.loginCaptchaEnabled)}
        onCancel={() => edit(null)}
      />
      <Field orientation="horizontal" className="max-w-xl items-center justify-between">
        <FieldContent>
          <FieldLabel htmlFor="login-captcha-enabled">登录图形验证码</FieldLabel>
          <FieldDescription>开启后，所有租户和平台账号登录时都需要输入图形验证码。</FieldDescription>
        </FieldContent>
        <Switch
          id="login-captcha-enabled"
          checked={draft ?? policy.loginCaptchaEnabled}
          onCheckedChange={edit}
          disabled={draft === null || save.isPending}
        />
      </Field>
      <ConfigResetDialog
        open={reset}
        onOpenChange={confirm}
        onConfirm={() => save.mutate(policy.defaultLoginCaptchaEnabled)}
        isResetting={save.isPending}
        description="确认将登录验证码恢复为部署时的默认配置吗？"
      />
    </form>
  )
}
