import * as React from 'react'

import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useLogout } from '@/hooks/use-logout'
import type { LockStatus } from '@/lib/api/auth'
import { getSessionId, getSessionSignal } from '@/lib/auth-session'
import { ApiError, http, reportError } from '@/lib/http'
import {
  isScreenLockPending,
  readScreenLock,
  removeScreenLock,
  subscribeScreenLock,
  writeScreenLock
} from '@/lib/screen-lock'
import { getInitials } from '@/lib/utils'
import { useAuthStore } from '@/stores/auth/auth-provider'

import { useShellStore } from './shell-store'

export function useLockScreen() {
  const session = getSessionId()
  const marker = React.useSyncExternalStore(
    subscribeScreenLock,
    () => readScreenLock(session),
    () => null
  )
  const logout = useLogout()
  const logoutRef = React.useRef(logout)
  const registration = React.useRef<{ session: string; marker: string; request: Promise<string | null> } | null>(null)
  React.useEffect(() => {
    logoutRef.current = logout
  }, [logout])

  const lock = React.useCallback(async () => {
    if (session && session === getSessionId()) writeScreenLock(session)
  }, [session])

  const ensureRegistered = React.useCallback(async () => {
    if (!session || !marker) return null
    const signal = getSessionSignal()
    const current = () => !signal.aborted && session === getSessionId() && marker === readScreenLock(session)
    if (!current()) return null
    const previous = registration.current
    if (previous?.session === session && previous.marker === marker) return previous.request
    if (!isScreenLockPending(session)) return marker
    const boundSession = session
    async function register() {
      if (!current()) return null
      if (!isScreenLockPending(boundSession)) return marker
      try {
        const status = await http.get<LockStatus>('/auth/session-status', {
          signal,
          silent: true,
          skipAuthRefresh: true
        })
        if (!current()) return null
        if (!status.lockPasswordSet) {
          await logoutRef.current()
          return null
        }
        const confirmed =
          status.screenLockId ??
          (await http.post<string>('/auth/screen-lock', { marker }, { signal, silent: true, skipAuthRefresh: true }))
        if (!current()) return null
        writeScreenLock(boundSession, confirmed)
        return confirmed
      } catch (error) {
        if (current() && error instanceof ApiError && error.status === 401) {
          await logoutRef.current({ revokeOnServer: false })
          return null
        }
        throw error
      }
    }
    // 同一浏览器中的标签页按顺序登记，避免稍晚到达的登记重新锁定已经解开的会话。
    const request = navigator.locks
      ? navigator.locks.request('adms.screen-lock:' + session, { signal }, register)
      : register()
    registration.current = { session, marker, request }
    try {
      return await request
    } finally {
      if (registration.current?.request === request) registration.current = null
    }
  }, [marker, session])

  React.useEffect(() => {
    const check = () => void ensureRegistered().catch(() => undefined)
    check()
    window.addEventListener('online', check)
    return () => window.removeEventListener('online', check)
  }, [ensureRegistered])

  const unlock = React.useCallback(
    async (password: string) => {
      const registered = await ensureRegistered()
      if (!session || !registered || session !== getSessionId() || registered !== readScreenLock(session)) return false
      const signal = getSessionSignal()
      try {
        const result = await http.post<boolean>(
          '/auth/screen-unlock',
          { lockPassword: password, marker: registered },
          { signal, silent: true, skipAuthRefresh: true }
        )
        if (result !== true) return false
      } catch (error) {
        // 密码错误和会话失效都可能返回 401。用独立会话探测决定是否结束登录。
        if (!(error instanceof ApiError && error.status === 401)) throw error
        try {
          const status = await http.get<LockStatus>('/auth/session-status', {
            signal,
            silent: true,
            skipAuthRefresh: true
          })
          if (!status.lockPasswordSet && !signal.aborted && session === getSessionId()) await logoutRef.current()
        } catch (probeError) {
          if (!(probeError instanceof ApiError && probeError.status === 401)) throw probeError
          if (!signal.aborted && session === getSessionId()) await logoutRef.current({ revokeOnServer: false })
        }
        return false
      }
      if (signal.aborted || session !== getSessionId() || registered !== readScreenLock(session)) return false
      removeScreenLock(session)
      return true
    },
    [ensureRegistered, session]
  )

  return { locked: marker !== null, lock, unlock }
}

/** 页头、快捷键共用 shell 的锁屏请求。密码在账号安全页预设。 */
export function LockScreenSetupDialog({ onLock }: { onLock: () => Promise<void> }) {
  const open = useShellStore(state => state.lockSetupOpen)
  React.useLayoutEffect(() => {
    if (!open || !useShellStore.getState().lockSetupOpen) return
    useShellStore.getState().setLockSetupOpen(false)
    void onLock().catch(error => reportError(error, '无法锁定屏幕'))
  }, [open, onLock])
  return null
}

function useClock() {
  const [now, setNow] = React.useState(() => new Date())

  React.useEffect(() => {
    const timer = window.setInterval(() => setNow(new Date()), 1000)
    return () => window.clearInterval(timer)
  }, [])

  return now
}

export function LockScreenOverlay({ onUnlock }: { onUnlock: (password: string) => Promise<boolean> }) {
  const user = useAuthStore(state => state.user)
  const logout = useLogout()
  const dialog = React.useRef<HTMLDialogElement>(null)
  React.useLayoutEffect(() => {
    const element = dialog.current
    element?.showModal()
    return () => element?.close()
  }, [])
  const now = useClock()
  const [password, setPassword] = React.useState('')
  const [error, setError] = React.useState('')
  const [verifying, setVerifying] = React.useState(false)
  const pending = React.useRef(false)
  const [logoutError, setLogoutError] = React.useState(false)
  const [loggingOut, setLoggingOut] = React.useState(false)
  const name = user?.nickname || user?.username || ''

  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    if (!password || pending.current) return
    pending.current = true
    setVerifying(true)
    setError('')
    try {
      if (!(await onUnlock(password))) setError('解锁失败，请检查锁屏密码')
      setPassword('')
    } catch (cause) {
      setPassword('')
      setError(cause instanceof Error ? cause.message : '无法验证锁屏密码，请重试')
    } finally {
      pending.current = false
      setVerifying(false)
    }
  }

  return (
    <dialog
      ref={dialog}
      onCancel={event => event.preventDefault()}
      aria-label="屏幕已锁定"
      className="fixed inset-0 m-0 h-dvh max-h-none w-screen max-w-none flex-col items-center justify-center gap-8 bg-background text-foreground backdrop:bg-background open:flex"
    >
      <div className="text-center tabular-nums">
        <div className="text-6xl font-semibold tracking-tight">
          {now.toLocaleTimeString('zh-CN', { hour: '2-digit', minute: '2-digit' })}
        </div>
        <div className="mt-2 text-sm text-muted-foreground">
          {now.toLocaleDateString('zh-CN', { year: 'numeric', month: 'long', day: 'numeric', weekday: 'long' })}
        </div>
      </div>
      <form onSubmit={submit} className="flex w-72 flex-col items-center gap-3">
        <Avatar className="size-16">
          <AvatarImage src={user?.avatar ?? undefined} alt={name} />
          <AvatarFallback>{getInitials(name)}</AvatarFallback>
        </Avatar>
        <span className="font-medium">{name}</span>
        <Input
          type="password"
          autoFocus
          autoComplete="off"
          placeholder="输入锁屏密码解锁"
          aria-label="锁屏密码"
          disabled={verifying || loggingOut}
          aria-invalid={Boolean(error) || undefined}
          value={password}
          onChange={event => {
            setPassword(event.target.value)
            setError('')
          }}
        />
        {error && (
          <span role="alert" className="text-xs text-destructive">
            {error}
          </span>
        )}
        <Button type="submit" className="w-full" disabled={!password || verifying || loggingOut}>
          解锁
        </Button>
        <Button
          type="button"
          variant="link"
          size="sm"
          className="text-muted-foreground"
          disabled={loggingOut || verifying}
          onClick={async () => {
            setLoggingOut(true)
            setLogoutError(false)
            try {
              setLogoutError(!(await logout()))
            } finally {
              setLoggingOut(false)
            }
          }}
        >
          忘记密码？重新登录
        </Button>
        {logoutError && (
          <span role="alert" className="text-xs text-destructive">
            退出失败，屏幕仍已锁定。请重试。
          </span>
        )}
      </form>
    </dialog>
  )
}
