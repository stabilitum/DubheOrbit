import * as React from 'react'

import { useQuery } from '@tanstack/react-query'
import { Link, useRouter } from '@tanstack/react-router'
import { Bell, CircleUser, Lock, LogOut, MessageSquare, RotateCw, Settings } from 'lucide-react'
import { useShallow } from 'zustand/react/shallow'

import { Avatar, AvatarBadge, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuShortcut,
  DropdownMenuTrigger
} from '@/components/ui/dropdown-menu'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { useLogout } from '@/hooks/use-logout'
import { inboxPage } from '@/lib/api/notices'
import { getSessionId } from '@/lib/auth-session'
import { ApiError } from '@/lib/http'
import { getInitials } from '@/lib/utils'
import { IamPermissions } from '@/security/iam-permissions'
import { useAuthStore } from '@/stores/auth/auth-provider'
import { usePreferencesStore } from '@/stores/preferences/preferences-provider'

import { useShellStore } from '../shell-store'

export function HeaderIconButton({
  label,
  onClick,
  children,
  ...props
}: React.ComponentProps<typeof Button> & { label: string }) {
  return (
    <Tooltip>
      <TooltipTrigger
        render={<Button variant="ghost" size="icon-sm" aria-label={label} onClick={onClick} {...props} />}
      >
        {children}
      </TooltipTrigger>
      <TooltipContent side="bottom" sideOffset={8}>
        {label}
      </TooltipContent>
    </Tooltip>
  )
}

export function RefreshButton() {
  const router = useRouter()
  const refresh = useShellStore(state => state.refresh)

  return (
    <HeaderIconButton
      label="刷新页面"
      onClick={() => {
        refresh()
        void router.invalidate()
      }}
    >
      <RotateCw />
    </HeaderIconButton>
  )
}

export function LockScreenButton() {
  const setOpen = useShellStore(state => state.setLockSetupOpen)

  return (
    <HeaderIconButton label="锁定屏幕" onClick={() => setOpen(true)}>
      <Lock />
    </HeaderIconButton>
  )
}

export function NotificationButton() {
  const router = useRouter()
  const visible = useAuthStore(
    state =>
      Boolean(state.user?.tenantCode && !state.user.bootstrapAdmin) &&
      state.permissions.includes(IamPermissions.dashboardView)
  )
  const session = getSessionId()
  const inbox = inboxPage(session, 0, 1, true, true)
  const unread = useQuery({
    queryKey: inbox.queryKey,
    queryFn: ({ signal }) => inbox.queryFn(signal),
    enabled: visible && !!session,
    retry: false,
    refetchInterval: ({ state: { error } }) =>
      error instanceof ApiError && (error.status === 401 || error.status === 403) ? false : 60_000
  })
  if (!visible) return null
  const count = unread.isSuccess ? unread.data.total : 0
  return (
    <HeaderIconButton
      className="relative"
      label={count > 0 ? `公告收件箱，${count} 条未读` : '公告收件箱'}
      onClick={() => void router.navigate({ to: '/user/message' })}
    >
      <Bell />
      {count > 0 && <span aria-hidden className="absolute end-1 top-1 size-2 rounded-full bg-primary" />}
    </HeaderIconButton>
  )
}

export function PreferencesButton() {
  const setOpen = useShellStore(state => state.setPreferencesOpen)

  return (
    <HeaderIconButton label="偏好设置" onClick={() => setOpen(true)}>
      <Settings />
    </HeaderIconButton>
  )
}

export function UserMenu({ showPreferences }: { showPreferences: boolean }) {
  const setPreferencesOpen = useShellStore(state => state.setPreferencesOpen)
  const user = useAuthStore(state => state.user)
  const logout = useLogout()
  const setLockSetupOpen = useShellStore(state => state.setLockSetupOpen)
  const { lockScreen, shortcutLock, shortcutLogout } = usePreferencesStore(
    useShallow(state => ({
      lockScreen: state.values.widget_lock_screen,
      shortcutLock: state.values.shortcut_enable && state.values.shortcut_lock_screen,
      shortcutLogout: state.values.shortcut_enable && state.values.shortcut_logout
    }))
  )

  const name = user?.nickname || user?.username || ''
  const inbox =
    Boolean(user?.tenantCode && !user.bootstrapAdmin) && user?.permissions.includes(IamPermissions.dashboardView)
  const email = user?.email ?? ''

  return (
    <DropdownMenu>
      <DropdownMenuTrigger aria-label="账户菜单" render={<button type="button" className="rounded-full" />}>
        <Avatar>
          <AvatarImage src={user?.avatar ?? undefined} alt={name} />
          <AvatarFallback>{getInitials(name)}</AvatarFallback>
          <AvatarBadge className="bg-green-600 dark:bg-green-800" />
        </Avatar>
      </DropdownMenuTrigger>
      <DropdownMenuContent className="min-w-56 space-y-1 rounded-lg" side="bottom" align="end" sideOffset={4}>
        <div className="flex items-center gap-2 px-1 py-1.5">
          <Avatar className="size-9 rounded-lg">
            <AvatarImage src={user?.avatar ?? undefined} alt={name} />
            <AvatarFallback>{getInitials(name)}</AvatarFallback>
          </Avatar>
          <div className="grid min-w-0 flex-1 text-left text-sm leading-tight">
            <span className="truncate font-semibold">{name}</span>
            <span className="truncate text-xs text-muted-foreground">{email}</span>
          </div>
        </div>
        {user?.deptName || user?.roleNames?.length ? (
          <div className="flex flex-wrap items-center gap-1 px-2 pb-1 text-xs text-muted-foreground">
            {user.deptName ? <span className="truncate">{user.deptName}</span> : null}
            {user.roleNames?.map(role => (
              <span key={role} className="rounded-sm border px-1">
                {role}
              </span>
            ))}
          </div>
        ) : null}
        <DropdownMenuSeparator />
        <DropdownMenuGroup>
          <DropdownMenuItem render={<Link to="/dashboard/profile" />}>
            <CircleUser />
            个人信息
          </DropdownMenuItem>
          {inbox && (
            <DropdownMenuItem render={<Link to="/user/message" />}>
              <MessageSquare />
              公告收件箱
            </DropdownMenuItem>
          )}
          {showPreferences && (
            <DropdownMenuItem onClick={() => setPreferencesOpen(true)}>
              <Settings />
              偏好设置
            </DropdownMenuItem>
          )}
          {lockScreen && (
            <DropdownMenuItem onClick={() => setLockSetupOpen(true)}>
              <Lock />
              锁定屏幕
              {shortcutLock && <DropdownMenuShortcut>Alt L</DropdownMenuShortcut>}
            </DropdownMenuItem>
          )}
        </DropdownMenuGroup>
        <DropdownMenuSeparator />
        <DropdownMenuItem onClick={() => void logout()}>
          <LogOut />
          登出系统
          {shortcutLogout && <DropdownMenuShortcut>Alt Q</DropdownMenuShortcut>}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
