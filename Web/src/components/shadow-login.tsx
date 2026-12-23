import { useEffect, useRef, useState, type ReactNode } from 'react'
import { useRouterState } from '@tanstack/react-router'

import { LoadingState } from '@/components/loading-state'
import { TenantStatusSheet } from '@/components/tenant-status-sheet'
import { Button } from '@/components/ui/button'
import { getSessionId, setSession } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { useAuthStore } from '@/stores/auth/auth-provider'

type ShadowTenant = { code: string; name: string; enabled: boolean; sessionEpoch: string }

export function ShadowLogin({ tenant }: { tenant: ShadowTenant }) {
  const [open, setOpen] = useState(false)
  const session = getSessionId()
  return (
    <>
      <Button variant="outline" size="sm" disabled={!session || !tenant.enabled} onClick={() => setOpen(true)}>
        影子登录
      </Button>
      {open && session && (
        <TenantStatusSheet
          tenant={{ ...tenant, epoch: tenant.sessionEpoch, session, action: 'shadow', packageId: '' }}
          close={() => setOpen(false)}
        />
      )}
    </>
  )
}

function ShadowPage({ page, children }: { page: string; children: ReactNode }) {
  const [navigationId] = useState(() => crypto.randomUUID())
  const request = useRef<Promise<void> | null>(null)
  const [attempt, retry] = useState(0)
  const [receipt, setReceipt] = useState<'pending' | 'recorded' | 'failed'>('pending')

  useEffect(() => {
    let current = true
    // StrictMode 会重挂载副作用；同一次页面进入始终等待同一个回执。
    request.current ??= http.post<void>(
      '/platform/shadow/events',
      { page, navigationId },
      { silent: true, skipAuthRefresh: true }
    )
    void request.current.then(
      () => {
        if (current) setReceipt('recorded')
      },
      () => {
        if (current) setReceipt('failed')
      }
    )
    return () => {
      current = false
    }
  }, [attempt, page, navigationId])

  return (
    <>
      {/* 保持查询订阅，回执到达前同时隔离显示、焦点和点击。 */}
      <div className={receipt === 'recorded' ? 'contents' : 'hidden'} inert={receipt !== 'recorded'}>
        {children}
      </div>
      {receipt === 'pending' && <LoadingState label="正在记录页面访问" />}
      {receipt === 'failed' && (
        <div role="alert" className="flex items-center gap-3 p-4">
          页面访问记录未获确认。
          <Button
            variant="outline"
            onClick={() => {
              request.current = null
              setReceipt('pending')
              retry(value => value + 1)
            }}
          >
            重试
          </Button>
        </div>
      )}
    </>
  )
}

export function ShadowContent({ children }: { children: ReactNode }) {
  const session = useAuthStore(state => state.user?.sessionId ?? getSessionId())
  const page = useRouterState({ select: state => state.location.pathname })
  if (!session?.startsWith('shadow-')) return children
  return (
    <ShadowPage key={session + page} page={page}>
      {children}
    </ShadowPage>
  )
}

function ShadowSession({ session, children }: { session: string; children: ReactNode }) {
  const pending = useRef(false)
  const [leaving, setLeaving] = useState(false)
  const [error, setError] = useState('')

  async function leave() {
    if (pending.current || session !== getSessionId()) return
    pending.current = true
    setLeaving(true)
    setError('')
    try {
      const result = await http.del<{ sessionId: string }>('/platform/shadow', { silent: true, skipAuthRefresh: true })
      if (!result.sessionId || result.sessionId.startsWith('shadow-')) throw new Error('平台会话响应无效')
      setSession(result.sessionId)
      window.location.replace('/tenant/management')
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : '退出影子登录失败')
      pending.current = false
      setLeaving(false)
    }
  }

  return (
    <>
      <div className="flex items-center justify-end gap-3 border-b bg-background px-4 py-1 text-sm">
        <span>影子登录中</span>
        {error && <span role="alert">{error}</span>}
        <Button variant="outline" size="sm" disabled={leaving} onClick={() => void leave()}>
          退出影子登录
        </Button>
      </div>
      {children}
    </>
  )
}

export function ShadowWorkspace({ children }: { children: ReactNode }) {
  const session = useAuthStore(state => state.user?.sessionId) ?? getSessionId()
  if (!session?.startsWith('shadow-')) return children
  return (
    <ShadowSession key={session} session={session}>
      {children}
    </ShadowSession>
  )
}
