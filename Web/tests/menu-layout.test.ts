import { describe, expect, it } from 'vitest'

import { tenantRoutes } from '@/lib/api/auth'
import { IamPermissions } from '@/security/iam-permissions'
import type { RouteResp } from '@/lib/api/types'
import { firstMenuLeaf, isMenuRootActive, toMenuGroups, toMenuRoots, toMenuTree } from '@/navigation/menu'
import { AGENT_PATH, ANALYSIS_PATH, HOME_PATH } from '@/navigation/route-titles'

function route(id: number, path: string, options: Partial<RouteResp> = {}): RouteResp {
  return { id, path, type: 2, parentId: 0, title: path, name: path, component: '', ...options }
}

const routes = [
  route(1, '/system', {
    type: 1,
    title: '系统管理',
    children: [
      route(2, '/system/user'),
      route(3, '/system/log', { type: 1, children: [route(4, '/system/log/sms?tab=send')] }),
      route(5, '/system/hidden', { isHidden: true }),
      route(6, '', { type: 3 })
    ]
  }),
  route(7, 'https://example.org', { isExternal: true })
]

const dashboardPages = [HOME_PATH, ANALYSIS_PATH, AGENT_PATH]

describe('menu layout projections', () => {
  it('shows dashboard pages directly under a labelled group even without backend routes', () => {
    const groups = toMenuGroups([])
    expect(groups.map(group => group.label)).toEqual(['仪表盘'])
    expect(groups[0].items.map(item => item.url)).toEqual(dashboardPages)
  })

  it('keeps the dashboard first without regrouping loose pages or nested backend directories', () => {
    const groups = toMenuGroups(routes)
    expect(groups.map(group => group.label)).toEqual(['仪表盘', undefined, '系统管理'])
    expect(groups[1].items).toMatchObject([{ id: '7', external: true }])
    expect(groups[2].items).toMatchObject([{ id: '2' }, { id: '3', subItems: [{ id: '4' }] }])
  })

  it('turns both directories into non-link parents in the classic sidebar', () => {
    const [tree] = toMenuTree(toMenuGroups(routes))
    expect(tree.items.map(item => [item.id, item.subItems?.map(child => child.url)])).toEqual([
      ['app-dashboard', dashboardPages],
      ['7', undefined],
      ['1', ['/system/user', '/system/log/sms?tab=send']]
    ])
    expect(tree.items.filter(item => item.subItems).map(item => item.url)).toEqual(['', ''])
  })

  it('keeps horizontal and split-layout roots selectable with the same active and first pages', () => {
    const roots = toMenuRoots(toMenuGroups(routes))
    expect(roots.map(root => root.id)).toEqual(['app-dashboard', '7', '1'])
    expect(roots[0].items.map(item => item.url)).toEqual(dashboardPages)
    expect(firstMenuLeaf(roots[0].items)?.url).toBe(HOME_PATH)
    expect(roots[1].link?.external).toBe(true)
    expect(roots.filter(root => isMenuRootActive(root, ANALYSIS_PATH))).toEqual([roots[0]])
    expect(roots.filter(root => isMenuRootActive(root, '/system/log/sms'))).toEqual([roots[2]])
    expect(roots.filter(root => isMenuRootActive(root, '/system/log/sms/'))).toEqual([roots[2]])
    expect(roots.filter(root => isMenuRootActive(root, '/system/log/'))).toEqual([])
  })
})

describe('租户菜单分组', () => {
  it('个人应用菜单只对有名册权限的账号开放', () => {
    const paths = (grants: string[]) =>
      tenantRoutes(grants).flatMap(node => node.children?.map(item => item.path) ?? [])
    expect(paths([IamPermissions.personalAppsView])).toEqual(['/open/app'])
    expect(paths([IamPermissions.usageUserView])).not.toContain('/open/app')
  })
  it('运营客户读取不同时显示套餐或组织管理入口', () => {
    const routes = tenantRoutes([IamPermissions.operatorCustomers])
    expect(routes.flatMap(root => root.children?.map(child => child.path) ?? [])).toEqual(['/tenant/management'])
  })
  it('只授予凭据查看和用户查看时，混合布局只显示对应的两个业务入口', () => {
    const nodes = tenantRoutes([IamPermissions.assetsCredentialView, IamPermissions.usageUserView])
    const roots = toMenuRoots(toMenuGroups(nodes))
    expect(roots.map(root => root.title)).toEqual(['仪表盘', '设备管理', '使用管理'])
    expect(roots[1].items.map(item => item.url)).toEqual(['/assets/credentials'])
    expect(roots[2].items.map(item => item.url)).toEqual(['/system/user'])
    expect(isMenuRootActive(roots[1], '/assets/credentials')).toBe(true)
    expect(isMenuRootActive(roots[1], '/assets/devices')).toBe(false)
  })

  it('仅授予数据库协议也有工作区入口，单有设备查看权限则没有', () => {
    expect(tenantRoutes([IamPermissions.remoteProtocolDatabase]).map(node => node.path)).toEqual(['/terminal'])
    expect(tenantRoutes([IamPermissions.assetsDeviceView]).some(node => node.path === '/terminal')).toBe(false)
  })

  it('查看触发规则不会同时获得动作规则入口', () => {
    const routes = tenantRoutes([IamPermissions.alertsTriggerRuleView])
    expect(routes.map(root => root.title)).toEqual(['告警面板'])
    expect(routes[0].children?.map(child => child.path)).toEqual(['/alerts/triggers'])
  })

  it('租户设备目录权限可看默认选型，只有脚本权限时不显示设置入口', () => {
    const settings = (permission: string) =>
      tenantRoutes([permission]).some(root => root.children?.some(child => child.path === '/system/config'))
    expect(settings(IamPermissions.assetsDeviceView)).toBe(true)
    expect(settings(IamPermissions.assetsDeviceManage)).toBe(true)
    expect(settings(IamPermissions.idclScriptsView)).toBe(false)
  })

  it('空权限没有空目录，脚本只读保留三个原有入口', () => {
    expect(tenantRoutes([])).toEqual([])
    const routes = tenantRoutes([IamPermissions.idclScriptsView])
    expect(routes).toHaveLength(1)
    expect(routes[0].children?.map(child => [child.id, child.parentId, child.path])).toEqual([
      [41, 40, '/scripts'],
      [43, 40, '/schedule/job'],
      [42, 40, '/schedule/log']
    ])
  })
})
