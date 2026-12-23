import { createRootRoute, Outlet, redirect } from '@tanstack/react-router'

import { useEffect } from 'react'
import { useSiteOptions } from '@/hooks/use-site-options'
import { Toaster } from '@/components/ui/toast'
import { TooltipProvider } from '@/components/ui/tooltip'
import { AuthStoreProvider } from '@/stores/auth/auth-provider'
import { ShadowWorkspace } from '@/components/shadow-login'
import { PreferencesStoreProvider } from '@/stores/preferences/preferences-provider'

import { NotFound } from './-components/not-found'
import { RootError } from './-components/root-error'

export const Route = createRootRoute({
  beforeLoad: ({ location }) => {
    if (location.pathname === '/register' || location.pathname === '/login') {
      throw redirect({
        to: '/auth/login',
        replace: true
      })
    }
  },
  component: RootComponent,
  errorComponent: RootError,
  notFoundComponent: NotFound
})

function RootComponent() {
  const { favicon, description } = useSiteOptions()
  useEffect(() => {
    document.querySelector<HTMLLinkElement>('link[rel="icon"]')?.setAttribute('href', favicon)
    document.querySelector<HTMLMetaElement>('meta[name="description"]')?.setAttribute('content', description)
  }, [favicon, description])
  return (
    <TooltipProvider>
      <AuthStoreProvider>
        <PreferencesStoreProvider>
          <ShadowWorkspace>
            <Outlet />
          </ShadowWorkspace>
          <Toaster />
        </PreferencesStoreProvider>
      </AuthStoreProvider>
    </TooltipProvider>
  )
}
