import { ChoiceField } from '@/components/choice-field'
import { useCallback, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { ColumnDef, PaginationState } from '@tanstack/react-table'

import { DataTable } from '@/components/data-table'
import { EntityDrawer } from '@/components/entity-drawer'
import { ListPageCard } from '@/components/list-page-card'
import { QueryState } from '@/components/query-state'
import { TableFillArea } from '@/components/table-fill-area'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { useFullscreenTransition } from '@/hooks/use-fullscreen-transition'
import { useListTable } from '@/hooks/use-list-table'
import { inboxPage, noticePath, type NoticeEntry as Entry } from '@/lib/api/notices'
import type { PageResp } from '@/lib/api/types'
import { getSessionId } from '@/lib/auth-session'
import type { DataTableFeatures } from '@/lib/data-table-features'
import { http } from '@/lib/http'
import { IamPermissions } from '@/security/iam-permissions'
import { useAuthStore } from '@/stores/auth/auth-provider'

type Audience = 'all' | 'department' | 'user'

function PublishDialog({ close }: { close: () => void }) {
  const [audience, setAudience] = useState<Audience>('all')
  const [keyword, setKeyword] = useState('')
  const [target, setTarget] = useState('')
  const [title, setTitle] = useState('')
  const [body, setBody] = useState('')
  const session = getSessionId()
  const client = useQueryClient()
  const recipients = useQuery({
    queryKey: ['notice-recipients', session, audience, keyword],
    enabled: audience !== 'all',
    queryFn: ({ signal }) =>
      http.get<{ id: string; name: string }[]>('/notices/recipients', { signal, query: { audience, keyword } })
  })
  const publish = useMutation({
    mutationFn: () => http.post('/notices', { title, body, audience, ...(audience === 'all' ? {} : { target }) }),
    onSuccess: async () => {
      if (session !== getSessionId()) return
      await Promise.all([
        client.invalidateQueries({
          queryKey: ['notice-inbox', session]
        }),
        client.invalidateQueries({ queryKey: ['dashboard-overview', session] })
      ])
      close()
    }
  })
  return (
    <Dialog
      open
      onOpenChange={open => {
        if (!open && !publish.isPending) close()
      }}
    >
      <DialogContent>
        <DialogHeader>
          <DialogTitle>发布公告</DialogTitle>
        </DialogHeader>
        <form
          className="grid gap-4"
          onSubmit={event => {
            event.preventDefault()
            if (!publish.isPending) publish.mutate()
          }}
        >
          <label>
            标题
            <Input required maxLength={160} value={title} onChange={e => setTitle(e.target.value)} />
          </label>
          <label>
            接收范围
            <ChoiceField
              className="block rounded-md border p-2"
              value={audience}
              onValueChange={value => {
                setAudience(value as Audience)
                setKeyword('')
                setTarget('')
              }}
              aria-label="接收范围"
              options={[
                { value: 'all', label: '本租户全体用户' },
                { value: 'department', label: '指定部门' },
                { value: 'user', label: '指定用户' }
              ]}
            />
          </label>
          {audience !== 'all' && (
            <>
              <label>
                搜索受众
                <Input
                  value={keyword}
                  maxLength={128}
                  onChange={e => {
                    setKeyword(e.target.value)
                    setTarget('')
                  }}
                />
              </label>
              {recipients.isError ? (
                <QueryState state="error" onRetry={() => void recipients.refetch()} />
              ) : (
                <label>
                  接收对象
                  <ChoiceField
                    required
                    className="block rounded-md border p-2"
                    value={target}
                    onValueChange={value => setTarget(value)}
                    aria-label="接收对象"
                    options={[
                      { value: '', label: '请选择' },
                      ...(recipients.data?.map(r => ({ value: r.id, label: r.name })) ?? [])
                    ]}
                  />
                </label>
              )}
            </>
          )}
          <label>
            正文
            <Textarea required maxLength={16000} value={body} onChange={e => setBody(e.target.value)} />
          </label>
          <Button
            type="submit"
            disabled={publish.isPending || !title.trim() || !body.trim() || (audience !== 'all' && !target)}
          >
            发布
          </Button>
        </form>
      </DialogContent>
    </Dialog>
  )
}

export function NoticeInbox({ manage = false, consent }: { manage?: boolean; consent?: string }) {
  const session = getSessionId()
  const [id, setId] = useState<string | null>(null)
  const [unreadOnly, setUnreadOnly] = useState(false)
  const [compose, setCompose] = useState(false)
  const permissions = useAuthStore(state => state.permissions)
  const { tenantCode, bootstrapAdmin } = useAuthStore(state => state.user) ?? {}
  const read =
    Boolean(consent) || (Boolean(tenantCode) && !bootstrapAdmin && permissions.includes(IamPermissions.dashboardView))
  const mayPublish =
    !consent && Boolean(tenantCode) && !bootstrapAdmin && permissions.includes(IamPermissions.publishNotice)
  const fullscreen = useFullscreenTransition()
  const buildQuery = useCallback(
    ({ pageIndex, pageSize }: PaginationState) => inboxPage(session, pageIndex, pageSize, unreadOnly, false, consent),
    [session, unreadOnly, consent]
  )
  const buildColumns = useCallback(
    (): ColumnDef<DataTableFeatures, Entry>[] => [
      {
        accessorKey: 'title',
        header: '标题',
        cell: ({ row }) => (
          <Button variant="link" onClick={() => setId(row.original.id)}>
            {row.original.title}
          </Button>
        )
      },
      {
        accessorKey: 'readAt',
        header: '阅读状态',
        cell: ({ row }) => (row.original.readAt ? '已读' : '未读')
      },
      {
        accessorKey: 'publishedAt',
        header: '发布时间',
        cell: ({ row }) => new Date(row.original.publishedAt).toLocaleString()
      }
    ],
    []
  )
  const { query, table, resetPage } = useListTable<Entry, PageResp<Entry>>({
    buildQuery,
    buildColumns,
    getRowId: row => row.id,
    enabled: read,
    revalidateScope: Boolean(consent),
    pageSize: manage ? 20 : 5,
    showPreviousRows: false
  })
  const client = useQueryClient()
  const receipt = useMutation({
    mutationFn: (noticeId: string) =>
      http.post(`${noticePath(consent)}/${noticeId}/read`, {}, { skipAuthRefresh: Boolean(consent) }),
    onSuccess: async (_, noticeId) => {
      if (session !== getSessionId()) return
      await Promise.all([
        client.invalidateQueries({
          queryKey: consent ? ['delegated-notice-inbox', session, consent] : ['notice-inbox', session]
        }),
        client.invalidateQueries({ queryKey: ['notice-detail', session, consent ?? null, noticeId] })
      ])
    }
  })
  const detail = useQuery({
    queryKey: ['notice-detail', session, consent ?? null, id],
    ...(consent ? { gcTime: 0, staleTime: 0, refetchInterval: 15000, retry: false } : {}),
    enabled: read && id !== null,
    queryFn: ({ signal }) =>
      http.get<{ title: string; body: string; readAt: string | null }>(`${noticePath(consent)}/${id}`, {
        signal,
        skipAuthRefresh: Boolean(consent)
      })
  })
  if (!read && !(manage && mayPublish)) return null
  return (
    <>
      <ListPageCard
        title={consent ? '代办公告收件箱' : '公告收件箱'}
        filters={
          read && (
            <Button
              size="sm"
              variant="outline"
              aria-pressed={unreadOnly}
              onClick={() => {
                setUnreadOnly(!unreadOnly)
                resetPage()
              }}
            >
              只看未读
            </Button>
          )
        }
        fullscreen={fullscreen}
        actions={manage && mayPublish && <Button onClick={() => setCompose(true)}>发布公告</Button>}
      >
        {read && (
          <TableFillArea fullscreen={fullscreen}>
            <DataTable
              table={table}
              isLoading={query.isPending}
              isError={query.isError}
              isShowingPreviousRows={false}
              onRetry={() => void query.refetch()}
            />
          </TableFillArea>
        )}
      </ListPageCard>
      {compose && manage && mayPublish && <PublishDialog close={() => setCompose(false)} />}
      <EntityDrawer open={read && id !== null} onClose={() => setId(null)} title="阅读公告">
        <article className="grid gap-4 overflow-auto p-5">
          {detail.isPending ? (
            '加载中…'
          ) : detail.isError ? (
            <QueryState state="error" onRetry={() => void detail.refetch()} />
          ) : (
            <>
              <h2>{detail.data.title}</h2>
              <p className="break-words whitespace-pre-wrap">{detail.data.body}</p>
              {detail.data.readAt ? (
                <span>已读</span>
              ) : (
                <Button disabled={receipt.isPending} onClick={() => id && receipt.mutate(id)}>
                  标为已读
                </Button>
              )}
            </>
          )}
        </article>
      </EntityDrawer>
    </>
  )
}
