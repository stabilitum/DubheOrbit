import { z } from 'zod'

import type { PreferenceValueMap } from './preferences-config'

export const layoutLabels = { left: '侧栏', top: '顶栏', 'left-top': '混合' } as const
export const layoutSchema = z.object({
  layoutMode: z.enum(['left', 'top', 'left-top']),
  showTagsView: z.boolean(),
  showLogo: z.boolean(),
  showFooter: z.boolean(),
  showThemeSwitch: z.boolean(),
  showScreenfull: z.boolean(),
  showSearchMenu: z.boolean(),
  cacheTagsView: z.boolean(),
  showGreyMode: z.boolean(),
  showColorWeakness: z.boolean(),
  greyDates: z.array(z.string().max(10)).max(64)
})
export type LayoutPolicy = z.infer<typeof layoutSchema>
export const defaultLayout: LayoutPolicy = {
  layoutMode: 'left-top',
  showTagsView: true,
  showLogo: true,
  showFooter: true,
  showThemeSwitch: true,
  showScreenfull: true,
  showSearchMenu: true,
  cacheTagsView: false,
  showGreyMode: false,
  showColorWeakness: false,
  greyDates: []
}

// 管理员配置的是北京时间（UTC+08:00）；日期匹配和下一次刷新共用同一日界线。
const dayMs = 24 * 60 * 60 * 1000
const beijingTime = (instant: Date) => instant.getTime() + 8 * 60 * 60 * 1000

export function untilLayoutMidnight(instant: Date) {
  return dayMs - (((beijingTime(instant) % dayMs) + dayMs) % dayMs)
}

export function layoutPreferences(policy: LayoutPolicy, today: Date): Partial<PreferenceValueMap> {
  const date = new Date(beijingTime(today)).toISOString().slice(0, 10)
  const rules = [date, date.slice(5), date.slice(8)]
  return {
    layout: ({ left: 'sidebar-nav', top: 'header-nav', 'left-top': 'mixed-nav' } as const)[policy.layoutMode],
    header_visible: true,
    navbar_style: 'sticky',
    tabbar_enable: policy.showTagsView,
    footer_enable: policy.showFooter,
    tabbar_persist: policy.cacheTagsView,
    widget_theme_toggle: policy.showThemeSwitch,
    widget_fullscreen: policy.showScreenfull,
    widget_global_search: policy.showSearchMenu,
    shortcut_search: policy.showSearchMenu,
    color_gray_mode: policy.showGreyMode || policy.greyDates.some(rule => rules.includes(rule)),
    color_weak_mode: policy.showColorWeakness
  }
}
