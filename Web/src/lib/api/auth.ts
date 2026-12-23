import { directoryPermissions, remotePath } from '@/lib/remote-workspace'
import { IamPermissions, recordingListPermissions } from '@/security/iam-permissions'

import { getSessionId, profileKey } from '@/lib/auth-session'
import { queryClient } from '@/lib/query-client'
import { getScreenLockRevision, readScreenLock, reconcileScreenLock, writeScreenLock } from '@/lib/screen-lock'
import { ApiError, http } from '@/lib/http'

import type { AccountLoginReq, LoginResp, RouteResp, UserInfoResp } from './types'

export type LockStatus = { lockPasswordSet: boolean; screenLockId: string | null; workspaceRevision?: string }

/** 仅在请求所属会话和本地标记仍一致时同步服务器结果。 */
export async function getSessionStatus(session: string, signal: AbortSignal) {
  const previous = readScreenLock(session)
  const revision = getScreenLockRevision()
  const status = await http.get<LockStatus>('/auth/session-status', { signal, silent: true })
  if (session === getSessionId() && !signal.aborted && revision === getScreenLockRevision()) {
    reconcileScreenLock(session, previous, status.screenLockId)
  }
  return status
}

/** 认证凭据仅进入请求层 JWE，浏览器使用服务端设置的 HttpOnly Cookie。 */
export function login(req: AccountLoginReq) {
  return http.post<LoginResp>('/auth/login', req, { skipAuthRefresh: true, silent: true })
}

export type RegisterParams = {
  username: string
  password: string
  confirmPassword: string
  invitationCode: string
  code: string
  captchaId?: string
}

/** 后端只从邀请码推导租户；凭据与邀请码仅出现在加密请求体中。 */
export function register(req: RegisterParams) {
  return http.post<{ tenantCode: string }>('/auth/register', req, { skipAuthRefresh: true, silent: true })
}

/** Clears the server session and the HttpOnly refresh cookie. */
export function logout() {
  return http.post<void>('/auth/logout', undefined, { skipAuthRefresh: true, silent: true })
}

type CurrentProfile = UserInfoResp & { primaryGroupName: string; screenLockId?: string }

// 首屏复用本次启动时服务端已核验的资料，主动刷新仍然回源。
function currentProfile(initial: boolean) {
  return queryClient.query({
    queryKey: profileKey(),
    queryFn: ({ signal }) => http.get<CurrentProfile>('/users/me', { signal }),
    staleTime: initial ? 10_000 : 0,
    gcTime: 10_000,
    retry: false
  })
}

/** 返回当前用户的权限、角色和部门。 */
export async function getUserInfo(initial = false) {
  const user = await currentProfile(initial)
  return { ...user, nickname: user.nickname ?? user.username, deptName: user.primaryGroupName }
}

/** Returns the menu tree the current user is allowed to see. */
export async function getUserRoutes(signal?: AbortSignal): Promise<RouteResp[]> {
  const session = getSessionId()
  const profile = await currentProfile(true)
  signal?.throwIfAborted()
  if (!session || session !== getSessionId() || profile.sessionId !== session) throw new Error('登录身份已变更')
  if (!profile.tenantCode) return []
  if (profile.bootstrapAdmin === false) return tenantRoutes(profile.permissions)
  if (profile.bootstrapAdmin !== true) return []
  return [
    {
      id: 21,
      parentId: 0,
      title: '系统管理',
      type: 1,
      path: '/system',
      name: 'system',
      component: '',
      children: [
        { id: 4, parentId: 21, title: '系统设置', type: 2, path: '/system/config', name: 'settings', component: '' },
        { id: 16, parentId: 21, title: '用户管理', type: 2, path: '/system/user', name: 'users', component: '' },
        { id: 13, parentId: 21, title: '角色管理', type: 2, path: '/system/role', name: 'roles', component: '' },
        { id: 11, parentId: 21, title: '部门管理', type: 2, path: '/system/dept', name: 'departments', component: '' },
        { id: 22, parentId: 21, title: '节点管理', type: 2, path: '/system/nodes', name: 'nodes', component: '' }
      ]
    },
    {
      id: 1,
      parentId: 0,
      title: '平台管理',
      type: 1,
      path: '/tenant',
      name: 'platform',
      component: '',
      children: [
        { id: 2, parentId: 1, title: '租户管理', type: 2, path: '/tenant/management', name: 'tenants', component: '' },
        { id: 3, parentId: 1, title: '套餐管理', type: 2, path: '/tenant/package', name: 'packages', component: '' }
      ]
    }
  ]
}

type Page = readonly [id: number, title: string, path: string, name: string, ...permissions: string[]]

/** 按当前会话的有效权限产生菜单；所有布局共用相同的叶子路由和标识。 */
export function tenantRoutes(permissions: readonly string[]): RouteResp[] {
  const granted = new Set(permissions)
  const menu: RouteResp[] = []
  const pages = (parentId: number, entries: Page[]): RouteResp[] =>
    entries.flatMap(([id, title, path, name, ...required]) =>
      required.some(key => granted.has(key)) ? [{ id, parentId, title, path, name, type: 2, component: '' }] : []
    )
  const group = (id: number, title: string, path: string, name: string, entries: Page[]) => {
    const children = pages(id, entries)
    if (children.length) menu.push({ id, parentId: 0, title, path, name, type: 1, component: '', children })
  }
  const p = IamPermissions
  menu.push(...pages(0, [[19, '远程连接', remotePath, 'terminal', ...directoryPermissions]]))
  group(1, '客户运营', '/tenant', 'operations', [
    [2, '运营客户', '/tenant/management', 'customers', p.operatorCustomers]
  ])
  const deviceCatalog = [p.assetsDeviceView, p.assetsDeviceCreate, p.assetsDeviceManage]
  group(20, '设备管理', '/assets', 'assets', [
    [14, '设备管理', '/assets/devices', 'asset-devices', p.assetsDeviceView],
    [15, '平台管理', '/assets/platforms', 'asset-platforms', ...deviceCatalog],
    [17, '凭据管理', '/assets/credentials', 'asset-credentials', p.assetsCredentialView],
    [12, '分组管理', '/assets/groups', 'asset-groups', ...deviceCatalog]
  ])
  group(30, '告警面板', '/alerts', 'alerts', [
    [31, '实时告警', '/alerts/live', 'alerts-live', p.alertsLiveView],
    [32, '告警记录', '/alerts/records', 'alerts-records', p.alertsRecordsView],
    [33, '触发规则', '/alerts/triggers', 'alerts-triggers', p.alertsTriggerRuleView],
    [34, '动作规则', '/alerts/actions', 'alerts-actions', p.alertsActionRuleView]
  ])
  group(40, '控制脚本', '/idcl', 'idcl', [
    [41, '脚本管理', '/scripts', 'scripts', p.idclScriptsView],
    [43, '任务管理', '/schedule/job', 'event-tasks', p.idclScriptsView],
    [42, '任务日志', '/schedule/log', 'task-log', p.idclScriptsView]
  ])
  group(50, '使用管理', '/usage-management', 'usage', [
    [11, '部门管理', '/system/dept', 'departments', p.usageUserGroupView],
    [16, '用户管理', '/system/user', 'users', p.usageUserView],
    [13, '角色管理', '/system/role', 'roles', p.usageRoleView]
  ])
  group(21, '系统管理', '/system', 'system', [
    [4, '系统设置', '/system/config', 'settings', ...deviceCatalog, p.assetsSelfGrantsConfigure],
    [10, '通知公告', '/system/notice', 'notices', p.dashboardView, p.publishNotice],
    [22, '应用管理', '/open/app', 'personal-apps', p.personalAppsView],
    [18, '审计日志', '/system/audit-log', 'audit-log', p.systemAuditLogView, ...recordingListPermissions]
  ])
  return menu
}

/** 只有服务端明确拒绝 Cookie 才进入匿名视图；网络故障不冒充退出。 */
export async function probeCurrentSession(): Promise<CurrentProfile | null> {
  const profile = await probeProfile()
  if (profile || window.location.pathname.replace(/[/]$/, '') !== remotePath) return profile
  // 新窗口首次导航与登录 Cookie 落盘可能重叠，匿名结果仅在服务端复核后生效。
  await new Promise(resolve => window.setTimeout(resolve, 150))
  return probeProfile()
}

async function probeProfile(): Promise<CurrentProfile | null> {
  try {
    const user = await http.get<CurrentProfile>('/users/me', {
      silent: true,
      skipAuthRefresh: true
    })
    if (!user?.sessionId || typeof user.sessionId !== 'string') throw new Error('无效的会话响应')
    if (user.screenLockId) writeScreenLock(user.sessionId, user.screenLockId)
    return user
  } catch (error) {
    if (error instanceof ApiError && error.status === 401 && error.code !== 'SESSION_CHANGED') return null
    throw error
  }
}
