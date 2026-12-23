import type { PageResp } from './types'
import { http } from '@/lib/http'

export type NoticeEntry = { id: string; title: string; publishedAt: string; readAt: string | null }

export function noticePath(consent?: string) {
  return consent ? `/notices/delegations/${encodeURIComponent(consent)}` : '/notices'
}

/** 顶栏与收件箱按同一会话、已读条件和分页缓存，回执成功后共同失效。 */
export function inboxPage(
  session: string | null,
  pageIndex: number,
  pageSize: number,
  unreadOnly: boolean,
  passive = false,
  consent?: string
) {
  return {
    queryKey: [
      ...(consent ? ['delegated-notice-inbox', session, consent] : ['notice-inbox', session]),
      pageIndex,
      pageSize,
      unreadOnly
    ],
    queryFn: (signal: AbortSignal) =>
      http.get<PageResp<NoticeEntry>>(noticePath(consent), {
        signal,
        silent: passive,
        skipAuthRefresh: passive || Boolean(consent),
        query: { page: pageIndex + 1, pageSize, unreadOnly }
      })
  }
}
