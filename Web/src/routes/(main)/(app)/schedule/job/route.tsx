import { createFileRoute } from '@tanstack/react-router'

import { usePermission } from '@/hooks/use-permission'
import { getSessionId } from '@/lib/auth-session'
import { IamPermissions } from '@/security/iam-permissions'
import { JobList } from './-components/job-list'

export const Route = createFileRoute('/(main)/(app)/schedule/job')({
  component: Tasks
})

function Tasks() {
  const session = getSessionId()
  const { hasPermission } = usePermission()
  return session && hasPermission(IamPermissions.idclScriptsView) ? (
    <JobList key={session} session={session} writable={hasPermission(IamPermissions.idclScriptsManage)} />
  ) : (
    <p>无权查看事件任务。</p>
  )
}
