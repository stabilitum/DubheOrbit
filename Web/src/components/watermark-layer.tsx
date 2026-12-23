import { useMemo } from 'react'
import { usePreferencesStore } from '@/stores/preferences/preferences-provider'

function watermarkUrl(text: string, dark: boolean) {
  const color = dark ? 'rgba(255,255,255,0.08)' : 'rgba(0,0,0,0.07)'
  const safe = text.replace(/[<>&"']/g, ch => `&#${ch.charCodeAt(0)};`)
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="280" height="180"><text x="50%" y="50%" fill="${color}" font-size="15" font-family="sans-serif" text-anchor="middle" dominant-baseline="middle" transform="rotate(-22 140 90)">${safe}</text></svg>`
  return `url("data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}")`
}

/** 在页面或诊断弹窗上平铺调用方给定的身份；是否展示由业务入口决定。 */
export function WatermarkLayer({ text, panel = false }: { text: string; panel?: boolean }) {
  const dark = usePreferencesStore(state => state.resolvedThemeMode === 'dark')
  const backgroundImage = useMemo(() => watermarkUrl(text, dark), [text, dark])
  return <div aria-hidden data-slot={panel ? 'panel-watermark' : 'app-watermark'} style={{ backgroundImage }} />
}
