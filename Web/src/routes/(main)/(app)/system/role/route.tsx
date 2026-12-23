import { createFileRoute } from '@tanstack/react-router'

import { RoleList } from './-components/role-list'

import { CustomerIamDirectory } from '@/components/customer-iam-directory'
import { useAuthStore } from '@/stores/auth/auth-provider'

export const Route = createFileRoute('/(main)/(app)/system/role')({
  component: Page
})

function Page() {
  const user = useAuthStore(state => state.user)
  return user?.bootstrapAdmin ? (
    <CustomerIamDirectory key={user.sessionId} session={user.sessionId} kind="roles" />
  ) : (
    <RoleList />
  )
}
