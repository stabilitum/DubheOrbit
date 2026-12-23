import { describe, expect, it } from 'vitest'

import { requireRouteAccess, safeLocalHref } from '@/lib/route-access'

const base = 'https://admin.example.com/dashboard/workplace'

describe('safeLocalHref', () => {
  it('keeps a same-origin path with its query and fragment', () => {
    expect(safeLocalHref('/system/user?tab=role#top', '/home', base)).toBe('/system/user?tab=role#top')
  })

  it('rejects a protocol-relative URL that starts with a slash', () => {
    expect(safeLocalHref('//evil.example/path', '/home', base)).toBe('/home')
  })

  it('rejects other non-local targets', () => {
    for (const target of [undefined, null, 1, 'https://evil.example', 'javascript:alert(1)', '', 'system/user']) {
      expect(safeLocalHref(target, '/home', base)).toBe('/home')
    }
  })
})

describe('业务路由授权', () => {
  it('空菜单允许工作台，但不允许打开已登记的租户管理页', () => {
    expect(() => requireRouteAccess('/dashboard/workplace', [], [])).not.toThrow()
    expect(() => requireRouteAccess('/tenant/management', [], [])).toThrow()
  })
})
