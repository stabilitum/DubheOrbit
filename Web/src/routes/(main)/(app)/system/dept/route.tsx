import { createFileRoute } from '@tanstack/react-router'

import { useAuthStore } from '@/stores/auth/auth-provider'
import { PlatformOrganization } from './-components/platform-organization'
import { DeptList } from './-components/dept-list'

export const Route = createFileRoute('/(main)/(app)/system/dept')({
  component: DepartmentPage
})

function DepartmentPage() {
  const user = useAuthStore(state => state.user)
  if (!user) return null
  return user.bootstrapAdmin ? <PlatformOrganization key={user.sessionId} session={user.sessionId} /> : <DeptList />
}
