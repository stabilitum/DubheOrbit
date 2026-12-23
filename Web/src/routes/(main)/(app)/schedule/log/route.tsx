import { createFileRoute } from '@tanstack/react-router'
import { z } from 'zod'
import { usePermission } from '@/hooks/use-permission'
import { getSessionId } from '@/lib/auth-session'
import { IamPermissions } from '@/security/iam-permissions'
import { JobLogList } from './-components/job-log-list'

export const Route = createFileRoute('/(main)/(app)/schedule/log')({
  validateSearch: z.object({ jobId: z.string().max(64).optional(), jobName: z.string().max(255).optional() }),
  component: ScheduleLogPage
})

function ScheduleLogPage() {
  const { jobId, jobName } = Route.useSearch()
  const session = getSessionId()
  const { hasPermission } = usePermission()
  return session && hasPermission(IamPermissions.idclScriptsView) ? (
    <JobLogList
      key={`${session}:${jobId ?? ''}:${jobName ?? ''}`}
      session={session}
      initialJobId={jobId}
      initialJobName={jobName}
    />
  ) : (
    <p>无权查看任务日志。</p>
  )
}
