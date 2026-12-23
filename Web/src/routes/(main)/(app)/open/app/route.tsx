import { createFileRoute } from '@tanstack/react-router'
import { useAuthStore } from '@/stores/auth/auth-provider'
import { IamPermissions } from '@/security/iam-permissions'
import { AppList } from './-components/app-list'

export const Route = createFileRoute('/(main)/(app)/open/app')({ component: PersonalApps })

function PersonalApps() {
  const user = useAuthStore(s => s.user)
  if (!user) return null
  const mayManage = user.permissions.includes(IamPermissions.personalAppsManage)
  return !user.bootstrapAdmin && user.permissions.includes(IamPermissions.personalAppsView) ? (
    <AppList key={`${user.sessionId}:${mayManage}`} readOnly={!mayManage} personal />
  ) : (
    <p>无权查看个人应用。</p>
  )
}
