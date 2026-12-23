import { describe, expect, it } from 'vitest'

import { defaultLayout, layoutPreferences, untilLayoutMidnight } from '@/lib/preferences/platform-layout'
import { personalPreference } from '@/lib/preferences/preferences-config'

describe('平台布局', () => {
  it('固定页眉、默认混合布局且不缓存标签', () => {
    expect(layoutPreferences(defaultLayout, new Date())).toMatchObject({
      layout: 'mixed-nav',
      navbar_style: 'sticky',
      tabbar_persist: false,
      header_visible: true
    })
    expect(personalPreference('layout')).toBe(false)
    expect(personalPreference('theme_mode')).toBe(true)
  })

  it.each([
    ['15', '2027-05-14'],
    ['02-29', '2028-02-28'],
    ['2029-01-01', '2028-12-31']
  ])('北京时间零点启用 %s，次日零点恢复', (rule, utcDate) => {
    const policy = { ...defaultLayout, greyDates: [rule] }
    const midnight = Date.parse(`${utcDate}T16:00:00Z`)
    const active = (ms: number) => layoutPreferences(policy, new Date(ms)).color_gray_mode
    expect(active(midnight - 1)).toBe(false)
    expect(untilLayoutMidnight(new Date(midnight - 1))).toBe(1)
    expect(active(midnight)).toBe(true)
    const next = midnight + untilLayoutMidnight(new Date(midnight))
    expect(next - midnight).toBe(86_400_000)
    expect(active(next - 1)).toBe(true)
    expect(active(next)).toBe(false)
  })
})
