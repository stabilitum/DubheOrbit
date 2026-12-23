import type { QueryClient } from '@tanstack/react-query'
import type { useNavigate } from '@tanstack/react-router'

type Navigate = ReturnType<typeof useNavigate>

interface EndSessionOptions {
  clearAuthSession: () => void
  queryClient: QueryClient
  resetTabs: () => void
  navigate: Navigate
  redirect?: string
}

export async function endSession({ clearAuthSession, queryClient, resetTabs, navigate, redirect }: EndSessionOptions) {
  // 在任何异步导航前撤销当前身份。迟到的导航不能清除刚登录的另一身份的数据。
  clearAuthSession()
  resetTabs()
  queryClient.clear()
  if (redirect) {
    await navigate({ to: '/auth/login', search: { redirect }, replace: true })
  } else {
    await navigate({ to: '/auth/login', replace: true })
  }
}
