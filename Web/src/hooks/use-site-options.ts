import { useQuery } from '@tanstack/react-query'

import { http } from '@/lib/http'
import { siteOptionKeys } from '@/lib/query-keys'

import { defaultLayout, layoutSchema, type LayoutPolicy } from '@/lib/preferences/platform-layout'

type PublicBrand = {
  siteDescription: string
  siteCopyright: string
  siteFavicon: string
  siteName: string
  siteLogoUrl: string
  icpText: string
  layout: LayoutPolicy
  remoteWatermarkEnabled: boolean
  watermarkEnabled: boolean
}

/** 登录页和管理壳共享平台公开标识，不在浏览器中持久化租户配置。 */
export function useSiteOptions(refresh = false) {
  const { data } = useQuery({
    queryKey: siteOptionKeys.all,
    queryFn: async ({ signal }) => {
      const value = await http.get<PublicBrand>('/public/runtime-ui-settings', { signal, silent: true })
      return { ...value, layout: layoutSchema.parse(value.layout) }
    },
    refetchOnWindowFocus: true,
    refetchInterval: refresh ? 300_000 : false
  })
  const logo = new URL('/api/v1/public/assets/logo', window.location.origin)
  if (data?.siteLogoUrl) {
    try {
      const value = new URL(data.siteLogoUrl, window.location.origin)
      if (value.origin === logo.origin && value.pathname === logo.pathname) logo.search = value.search
    } catch {
      // 使用公开资源的规范地址。
    }
  }
  return {
    title: data?.siteName || 'ADMS',
    logo: data?.siteLogoUrl ? logo.pathname + logo.search : '/logo.svg',
    layout: data?.layout ?? defaultLayout,
    policyLoaded: data !== undefined,
    remoteWatermark: data?.remoteWatermarkEnabled ?? true,
    watermark: data?.watermarkEnabled ?? true,
    description: data?.siteDescription || 'ADMS 设备管理系统',
    favicon: data?.siteFavicon || '/favicon.ico',
    copyright: data?.siteCopyright || 'ADMS',
    beian: data?.icpText || ''
  }
}
