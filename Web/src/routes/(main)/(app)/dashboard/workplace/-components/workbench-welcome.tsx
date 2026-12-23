import { format, isValid, parseISO } from 'date-fns'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { getInitials } from '@/lib/utils'
import { useAuthStore } from '@/stores/auth/auth-provider'

export function WorkbenchWelcome() {
  const user = useAuthStore(state => state.user)
  const loginTime = parseISO(user?.loginTime?.trim() || '')
  const displayName = user?.nickname || user?.username || '朋友'

  return (
    <header className="grid min-w-0 grid-cols-[auto_minmax(0,1fr)] items-center gap-4 rounded-xl border bg-card p-4 text-card-foreground sm:grid-cols-[auto_minmax(0,1fr)_auto] sm:px-6 sm:py-5">
      <Avatar aria-hidden className="size-12 sm:size-14">
        <AvatarImage src={user?.avatar ?? undefined} alt="" />
        <AvatarFallback className="bg-primary/10 text-lg text-primary">{getInitials(displayName)}</AvatarFallback>
      </Avatar>
      <div className="min-w-0 space-y-1">
        <h1
          className="truncate font-heading text-xl leading-6 font-semibold tracking-tight sm:text-2xl sm:leading-7"
          title={`你好，${displayName}`}
        >
          你好，{displayName}
        </h1>
      </div>
      <dl
        aria-label="本次登录信息"
        className="col-span-full grid min-w-0 grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1 text-xs leading-5 tabular-nums sm:col-span-1 sm:max-w-72"
      >
        <dt className="text-muted-foreground">登录 IP</dt>
        <dd className="wrap-anywhere">{user?.loginIp?.trim() || '—'}</dd>
        <dt className="text-muted-foreground">登录时间</dt>
        <dd>{isValid(loginTime) ? format(loginTime, 'yyyy-MM-dd HH:mm:ss') : '—'}</dd>
      </dl>
    </header>
  )
}
