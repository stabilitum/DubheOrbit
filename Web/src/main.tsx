import { QueryClientProvider } from '@tanstack/react-query'
import { RouterProvider } from '@tanstack/react-router'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'

import { captureInvitation } from './lib/invitation'
import { probeCurrentSession } from './lib/api/auth'
import { hydrateSession } from './lib/auth-session'
import { registerVitePreloadRecovery } from './lib/chunk-recovery'
import { queryClient } from './lib/query-client'
import { getRouter } from './router'
import '@/styles/globals.css'

// 在路由和会话恢复前移除链接凭据，避免进入历史记录及路由诊断。
if (location.pathname === '/auth/login' && location.hash.startsWith('#invite=')) {
  captureInvitation(location.hash.slice(8))
  history.replaceState(history.state, '', '/auth/login?mode=register')
}
registerVitePreloadRecovery()

const root = createRoot(document.getElementById('root')!)

async function start() {
  try {
    await hydrateSession(probeCurrentSession)
  } catch {
    root.render(
      <main role="alert" className="grid min-h-screen place-content-center gap-3 text-center">
        <p>无法确认当前登录状态，请检查网络连接。</p>
        <button type="button" onClick={() => window.location.reload()}>
          重新连接
        </button>
      </main>
    )
    return
  }
  root.render(
    <StrictMode>
      <QueryClientProvider client={queryClient}>
        <RouterProvider router={getRouter()} />
      </QueryClientProvider>
    </StrictMode>
  )
}

void start()
