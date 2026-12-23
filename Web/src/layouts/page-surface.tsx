import { useLayoutEffect, useRef, type ReactNode } from 'react'

import { useRouterState } from '@tanstack/react-router'
import { useShouldReduceMotion } from '@animate-ui/react/utils/motion'

import { Spinner } from '@/components/ui/spinner'
import type { TransitionName } from '@/lib/preferences/layout'

const entranceFrames: Record<TransitionName, Keyframe[]> = {
  fade: [{ opacity: 0 }, { opacity: 1 }],
  'fade-slide': [
    { opacity: 0, transform: 'translateX(-12px)' },
    { opacity: 1, transform: 'none' }
  ],
  'fade-up': [
    { opacity: 0, transform: 'translateY(8px)' },
    { opacity: 1, transform: 'none' }
  ],
  'fade-down': [
    { opacity: 0, transform: 'translateY(-8px)' },
    { opacity: 1, transform: 'none' }
  ],
  'fade-shake': [0, -8, 6, -4, 2, 0].map((x, i) => ({ opacity: i / 5, transform: `translateX(${x}px)` }))
}

/** 已完成的页面切换仅重播入场动效，页面的挂载和卸载由路由管理。 */
export function PageSurface({
  showLoading,
  transition,
  children
}: {
  showLoading: boolean
  transition?: TransitionName
  children: ReactNode
}) {
  const loading = useRouterState({
    select: state => showLoading && state.status === 'pending' && state.location.href !== state.resolvedLocation?.href
  })
  const pathname = useRouterState({ select: state => state.resolvedLocation?.pathname })
  const surface = useRef<HTMLDivElement>(null)
  const reduceMotion = useShouldReduceMotion()

  useLayoutEffect(() => {
    if (!pathname || !transition || reduceMotion || !surface.current) return
    const animation = surface.current.animate(entranceFrames[transition], {
      duration: transition === 'fade-shake' ? 380 : transition === 'fade' ? 200 : 220,
      easing: transition === 'fade-shake' || transition === 'fade' ? 'ease-out' : 'cubic-bezier(0.16, 1, 0.3, 1)'
    })
    return () => animation.cancel()
  }, [pathname, transition, reduceMotion])

  return (
    <div ref={surface} data-slot="page-surface" className="relative flex min-h-0 w-full min-w-0 flex-1 flex-col">
      {children}
      {loading && (
        <div
          aria-hidden
          className="pointer-events-none absolute inset-0 z-10 flex items-start justify-center pt-24 motion-safe:animate-in motion-safe:delay-150 motion-safe:fill-mode-backwards motion-safe:fade-in"
        >
          <Spinner className="size-5 text-primary" />
        </div>
      )}
    </div>
  )
}
