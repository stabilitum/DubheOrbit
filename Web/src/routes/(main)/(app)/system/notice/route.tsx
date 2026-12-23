import { createFileRoute } from '@tanstack/react-router'

import { NoticeInbox } from '@/components/notice-inbox'

export const Route = createFileRoute('/(main)/(app)/system/notice')({
  component: () => <NoticeInbox manage />
})
