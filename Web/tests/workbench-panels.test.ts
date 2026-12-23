import { createElement, type ComponentType } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { DashboardOverview } from '@/components/dashboard-overview'
import { Route as Analysis } from '@/routes/(main)/(app)/dashboard/analysis/route'
import { Route as Workplace } from '@/routes/(main)/(app)/dashboard/workplace/route'
import { IamPermissions } from '@/security/iam-permissions'

const identity = vi.hoisted(() => ({
  session: 'session-a',
  tenantCode: 'a',
  platformAdmin: false,
  permissions: [] as string[]
}))
vi.mock('@/lib/auth-session', async importOriginal => ({
  ...(await importOriginal<typeof import('@/lib/auth-session')>()),
  getSessionId: () => identity.session
}))
vi.mock('@/stores/auth/auth-provider', () => ({
  useAuthStore: (select: (state: object) => unknown) =>
    select({
      permissions: identity.permissions,
      user: {
        nickname: '同名用户',
        tenantCode: identity.tenantCode,
        permissions: identity.permissions,
        bootstrapAdmin: identity.platformAdmin
      }
    })
}))

function render(client: QueryClient, Page: ComponentType) {
  return renderToStaticMarkup(createElement(QueryClientProvider, { client }, createElement(Page)))
}

beforeEach(() => {
  identity.session = 'session-a'
  identity.tenantCode = 'a'
  identity.platformAdmin = false
  identity.permissions = [IamPermissions.dashboardView]
})

describe('ADMS 工作区', () => {
  it('同名账号切换后展示各自收件箱；撤销权限后不再显示已缓存公告', () => {
    const client = new QueryClient()
    for (const [suffix, title] of [
      ['a', '甲方公告'],
      ['b', '乙方公告']
    ]) {
      client.setQueryData(['notice-inbox', `session-${suffix}`, 0, 5, false], {
        total: 1,
        list: [
          {
            id: '1',
            title,
            publishedAt: '2026-11-28T10:00:00Z',
            readAt: suffix === 'a' ? null : '2026-11-28T10:01:00Z'
          }
        ]
      })
    }
    const mine = render(client, Workplace.options.component!)
    expect(mine).toContain('同名用户')
    expect(mine).toContain('甲方公告')
    expect(mine).toContain('未读')
    expect(mine).not.toMatch(/乙方公告|赞助|Star 趋势|continew\.top/)
    identity.session = 'session-b'
    identity.tenantCode = 'b'
    const theirs = render(client, Workplace.options.component!)
    expect(theirs).toContain('乙方公告')
    expect(theirs).toContain('已读')
    expect(theirs).not.toContain('甲方公告')
    identity.permissions = []
    expect(render(client, Workplace.options.component!)).not.toMatch(/公告收件箱|乙方公告/)
  })

  it('平台管理员只见平台汇总且没有租户公告入口', () => {
    const client = new QueryClient()
    identity.tenantCode = 'RenamedOps'
    identity.platformAdmin = true
    identity.session = 'platform-session'
    client.setQueryData(['dashboard-overview', identity.session], {
      scope: 'platform',
      enabledTenants: 2,
      disabledTenants: 1,
      packages: 3
    })
    const markup = render(client, Analysis.options.component!)
    expect(markup).toContain('平台概况')
    expect(markup).toContain('启用租户')
    expect(markup).not.toMatch(/可阅读公告|授予有效功能的角色/)
    expect(render(client, Workplace.options.component!)).not.toContain('公告收件箱')
  })

  it('代办分析台不复用主账号、其他授权或其他登录的统计缓存', () => {
    const client = new QueryClient()
    client.setQueryData(['dashboard-overview', identity.session], {
      scope: 'platform',
      enabledTenants: 7,
      disabledTenants: 0,
      packages: 2
    })
    client.setQueryData(['delegated-dashboard-overview', identity.session, 'first'], {
      scope: 'tenant',
      roles: 1,
      features: 1,
      notices: 4
    })
    const view = (consent: string) => render(client, () => createElement(DashboardOverview, { consent }))
    expect(view('first')).toContain('可阅读公告')
    expect(view('first')).not.toContain('平台概况')
    expect(view('second')).not.toContain('可阅读公告')
    identity.session = 'another-session'
    expect(view('first')).not.toContain('可阅读公告')
  })

  it('统计为零显示空态，服务端失败保留重试入口，无权用户看不到缓存的统计', async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false, retryOnMount: false } } })
    const queryKey = ['dashboard-overview', identity.session]
    client.setQueryData(queryKey, { scope: 'tenant', roles: 0, features: 0, notices: 0 })
    expect(render(client, Analysis.options.component!)).toContain('暂无数据')
    client.removeQueries({ queryKey })
    await expect(
      client.fetchQuery({
        queryKey,
        queryFn: async () => {
          throw new Error('服务不可用')
        }
      })
    ).rejects.toThrow()
    expect(render(client, Analysis.options.component!)).toContain('数据加载失败')
    identity.permissions = []
    expect(render(client, Analysis.options.component!)).toContain('当前账号没有分析台权限')
  })
})
