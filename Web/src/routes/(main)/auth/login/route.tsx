import { useEffect, useState, useRef } from 'react'
import { http } from '@/lib/http'
import { takeInvitation } from '@/lib/invitation'
import { LoadingState } from '@/components/loading-state'
import { createFileRoute, Link } from '@tanstack/react-router'

import { AuthPending } from '../-components/auth-pending'
import { LoginForm } from '../-components/login-form'
import { RegisterForm } from '../-components/register-form'

export const Route = createFileRoute('/(main)/auth/login')({
  validateSearch: (search: Record<string, unknown>): { redirect?: string; mode?: 'register' } => ({
    redirect: typeof search.redirect === 'string' ? search.redirect : undefined,
    mode: search.mode === 'register' ? 'register' : undefined
  }),
  pendingComponent: AuthPending,
  component: LoginPage
})

function LoginPage() {
  const { redirect, mode } = Route.useSearch()
  const registering = mode === 'register'

  return (
    <div className="flex flex-col gap-6 p-6 md:p-8">
      <div className="flex flex-col">
        <h1 className="text-2xl font-bold">{registering ? '加入租户工作区' : '欢迎回来'}</h1>
        <p className="text-sm text-balance text-muted-foreground">
          {registering ? '账号将加入发出邀请的租户。' : '请输入租户 ID 和账号信息'}
        </p>
      </div>
      {registering ? <InvitationPage /> : <LoginForm redirectTo={redirect} />}
    </div>
  )
}

function InvitationPage() {
  const code = useRef('')
  const [valid, setValid] = useState<boolean>()
  useEffect(() => {
    code.current ||= takeInvitation()
    if (!code.current) {
      setValid(false)
      return
    }
    const controller = new AbortController()
    void http
      .post<boolean>(
        '/auth/invitation-preview',
        { invitationCode: code.current },
        { silent: true, skipAuthRefresh: true, signal: controller.signal }
      )
      .then(value => {
        if (!controller.signal.aborted) setValid(value)
      })
      .catch(() => {
        if (!controller.signal.aborted) setValid(false)
      })
    return () => controller.abort()
  }, [])
  return (
    <>
      {valid === undefined ? (
        <LoadingState label="正在核对邀请" />
      ) : valid ? (
        <RegisterForm invitationCode={code.current} />
      ) : (
        <p role="alert">邀请链接已失效或暂时无法验证，请重新打开链接或联系邀请人。</p>
      )}
      <Link className="text-sm text-primary underline" to="/auth/login">
        返回登录
      </Link>
    </>
  )
}
