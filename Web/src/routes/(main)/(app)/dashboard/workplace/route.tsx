import { createFileRoute } from '@tanstack/react-router'

import { NoticeInbox } from '@/components/notice-inbox'
import { WorkplaceActivity, WorkplaceTrend } from './-components/workplace-charts'
import { WorkbenchWelcome } from './-components/workbench-welcome'

export const Route = createFileRoute('/(main)/(app)/dashboard/workplace')({
  component: Workplace
})

function Workplace() {
  return (
    <div className="@container/main flex flex-col gap-4 md:gap-6">
      <WorkbenchWelcome />
      <div className="grid min-w-0 items-start gap-4 @[56rem]/main:has-[aside:not(:empty)]:grid-cols-[minmax(0,1fr)_clamp(20rem,32%,23rem)]">
        <div className="flex min-w-0 flex-col gap-4">
          <WorkplaceActivity />
          <WorkplaceTrend />
        </div>
        <aside className="grid min-w-0 items-start gap-4 empty:hidden">
          <NoticeInbox />
        </aside>
      </div>
    </div>
  )
}
