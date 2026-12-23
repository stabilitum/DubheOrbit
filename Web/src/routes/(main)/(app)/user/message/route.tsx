import { createFileRoute } from '@tanstack/react-router'

import { NoticeInbox } from '@/components/notice-inbox'

export const Route = createFileRoute('/(main)/(app)/user/message')({
  component: NoticeInbox
})
