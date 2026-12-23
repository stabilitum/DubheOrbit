import { LoadingState } from '@/components/loading-state'
import type { ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'

import { QueryState } from '@/components/query-state'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { IamPermissions } from '@/security/iam-permissions'
import { useAuthStore } from '@/stores/auth/auth-provider'

type ReadCache = {
  status: 'disabled' | 'unavailable' | 'online'
  waiting: number
  elapsedMs: number
  usedBytes: number | null
  budgetBytes: number | null
  hits: number | null
  misses: number | null
  evicted: number | null
  expired: number | null
  warmed: number
  warmFailures: number
  modelHits: number
  modelRebuilds: number
  hotRenewals: number
}

function CacheSummary({ cache }: { cache: ReadCache }) {
  const { usedBytes, budgetBytes, hits, misses } = cache
  const memory = (bytes: number | null) => (bytes ? (bytes / 1048576).toFixed(1) + ' MiB' : '—')
  const ratio = hits != null && misses != null && hits + misses > 0 ? (100 * hits) / (hits + misses) : null
  const rows = [
    ['内存占用 / 预算', memory(usedBytes) + ' / ' + memory(budgetBytes)],
    ['实例命中率', ratio === null ? '—' : ratio.toFixed(1) + '%'],
    ['连接池等待数', cache.waiting],
    ['本次探测耗时', cache.elapsedMs?.toFixed(1) + ' ms'],
    ['累计淘汰', cache.evicted?.toLocaleString() ?? '—'],
    ['累计过期', cache.expired?.toLocaleString() ?? '—'],
    ['租户投影维护成功次数', cache.warmed?.toLocaleString() ?? '—'],
    ['租户维护失败批次', cache.warmFailures?.toLocaleString() ?? '—'],
    ['本进程目录命中', cache.modelHits?.toLocaleString() ?? '—'],
    ['本进程目录回源', cache.modelRebuilds?.toLocaleString() ?? '—'],
    ['热点续期次数', cache.hotRenewals?.toLocaleString() ?? '—']
  ] as const
  return (
    <Card>
      <CardHeader>
        <CardTitle>Redis 读取缓存</CardTitle>
      </CardHeader>
      <CardContent>
        {cache.status === 'online' ? (
          <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {rows.map(([label, value]) => (
              <div key={label}>
                <dt className="text-sm text-muted-foreground">{label}</dt>
                <dd className="mt-1 font-medium tabular-nums">{value}</dd>
              </div>
            ))}
          </dl>
        ) : (
          <span className="text-muted-foreground">{cache.status === 'disabled' ? '未启用' : '暂不可用'}</span>
        )}
      </CardContent>
    </Card>
  )
}

type Overview =
  | { scope: 'platform'; enabledTenants: number; disabledTenants: number; packages: number; readCache?: ReadCache }
  | { scope: 'tenant'; roles: number; features: number; notices: number }

export function DashboardOverview({ consent, children }: { consent?: string; children?: ReactNode }) {
  const user = useAuthStore(state => state.user)
  const enabled = Boolean(
    user && (consent || user.bootstrapAdmin || user.permissions.includes(IamPermissions.dashboardView))
  )
  const query = useQuery({
    queryKey: consent
      ? ['delegated-dashboard-overview', getSessionId(), consent]
      : ['dashboard-overview', getSessionId()],
    ...(consent ? { gcTime: 0, staleTime: 0, refetchInterval: 15_000, retry: false } : {}),
    enabled,
    queryFn: ({ signal }) =>
      http.get<Overview>(
        consent ? `/dashboard/delegations/${encodeURIComponent(consent)}/overview` : '/dashboard/overview',
        { signal, skipAuthRefresh: Boolean(consent) }
      )
  })
  if (!enabled) return <QueryState state="empty" title="当前账号没有分析台权限" />
  if (query.isPending) return <LoadingState label="正在读取统计…" />
  if (query.isError) return <QueryState state="error" onRetry={() => void query.refetch()} />

  const overview = query.data
  const metrics: [string, number][] =
    overview.scope === 'platform'
      ? [
          ['启用租户', overview.enabledTenants],
          ['停用租户', overview.disabledTenants],
          ['套餐', overview.packages]
        ]
      : [
          ['授予有效功能的角色', overview.roles],
          ['有效功能', overview.features],
          ['可阅读公告', overview.notices]
        ]
  return (
    <section
      aria-label={consent ? '代办分析台' : '分析台'}
      className="@container/main flex min-w-0 flex-col gap-4 md:gap-6"
    >
      <h1 className="text-xl font-semibold">{overview.scope === 'platform' ? '平台概况' : '我的租户工作区'}</h1>
      {metrics.every(([, count]) => count === 0) ? (
        <QueryState state="empty" />
      ) : (
        <div className="grid gap-4 *:data-[slot=card]:bg-linear-to-t *:data-[slot=card]:from-primary/5 *:data-[slot=card]:to-card *:data-[slot=card]:shadow-xs sm:grid-cols-3 dark:*:data-[slot=card]:bg-card">
          {metrics.map(([label, count]) => (
            <Card key={label}>
              <CardHeader>
                <CardTitle>{label}</CardTitle>
              </CardHeader>
              <CardContent className="text-3xl leading-none font-medium tracking-tight tabular-nums">
                {count.toLocaleString()}
              </CardContent>
            </Card>
          ))}
        </div>
      )}
      {!consent && overview.scope === 'platform' && overview.readCache && <CacheSummary cache={overview.readCache} />}
      {children}
    </section>
  )
}
