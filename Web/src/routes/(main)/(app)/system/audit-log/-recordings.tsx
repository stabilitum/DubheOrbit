import { useCallback, useEffect, useRef, useState } from 'react'
import type { ColumnDef, PaginationState } from '@tanstack/react-table'

import { BatchActions } from '@/components/batch-actions'
import { pageSelectionColumn } from '@/components/batch-selection-column'
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription } from '@/components/ui/dialog'
import { ReviewForm } from '@/components/review-form'
import { DataTable } from '@/components/data-table'
import { ListPageCard } from '@/components/list-page-card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useFullscreenTransition } from '@/hooks/use-fullscreen-transition'
import { useListTable } from '@/hooks/use-list-table'
import { RecordingPlayer } from './-player'
import { ContentAudit } from './-content-audit'
import { silentOperationToken } from '@/lib/api/silent-operation'
import type { Playback } from '@/lib/api/recording-stream'
import { getSessionSignal } from '@/lib/auth-session'
import { http } from '@/lib/http'
import type { DataTableFeatures } from '@/lib/data-table-features'
import type { PageResp } from '@/lib/api/types'

type RecordingRow = Recording & { id: string; name: string }
const canDelete = (r: Recording) => ['COMPLETED', 'PENDING_REPLICATION', 'FAILED'].includes(r.state)
type Recording = {
  playbackAvailable: boolean
  recordingId: string
  deviceName: string
  deviceAddress: string
  username: string
  protocol: string
  state: string
  startedAt: string
  finishedAt: string | null
}

const empty = { keyword: '', start: '', end: '' }
const labels: Record<string, string> = {
  STARTING: '准备中',
  RECORDING: '录制中',
  COMPLETED: '已完成',
  FAILED: '失败',
  PENDING_REPLICATION: '待复制'
}

export function Recordings({
  session,
  canManage,
  canPlay,
  canAudit
}: {
  session: string | null
  canManage: boolean
  canPlay: boolean
  canAudit: boolean
}) {
  const [batch, setBatch] = useState(false)
  const [picked, pick] = useState<string[]>([])
  const [queue, setQueue] = useState<string[]>([])
  const [retention, setRetention] = useState<string | null>(null)
  const [notice, setNotice] = useState('')
  const target = retention ?? queue[0]
  const [auditing, setAuditing] = useState<Recording | null>(null)
  const [draft, setDraft] = useState(empty)
  const [filters, setFilters] = useState(empty)
  const [player, setPlayer] = useState<{
    title: string
    playback?: Playback
    error?: string
    exportOnly?: boolean
  } | null>(null)
  const request = useRef<AbortController | null>(null)
  useEffect(() => () => request.current?.abort(), [session, canPlay])
  const open = useCallback(
    async (row: Recording, exportOnly = false) => {
      if (!canPlay || !row.playbackAvailable) return
      request.current?.abort()
      request.current = new AbortController()
      const signal = AbortSignal.any([request.current.signal, getSessionSignal()])
      const title = `${row.deviceName} · ${row.username}`
      setPlayer({ title, exportOnly })
      try {
        const authorizationToken = await silentOperationToken(`remote.recording.playback:${row.recordingId}`, session)
        signal.throwIfAborted()
        const playback = await http.post<Playback>(
          `/remote/recordings/${encodeURIComponent(row.recordingId)}/playback`,
          { authorizationToken },
          { signal, silent: true, skipAuthRefresh: true }
        )
        signal.throwIfAborted()
        if (!playback.playbackToken || playback.recordingId !== row.recordingId) throw new Error('录像播放授权无效')
        setPlayer({ title, playback, exportOnly })
      } catch (error) {
        if (!signal.aborted)
          setPlayer({ title, exportOnly, error: error instanceof Error ? error.message : '录像授权失败' })
      }
    },
    [session, canPlay]
  )
  const fullscreen = useFullscreenTransition()
  const buildQuery = useCallback(
    ({ pageIndex, pageSize }: PaginationState) => ({
      queryKey: ['recordings', session, filters, pageIndex, pageSize],
      queryFn: (signal: AbortSignal) =>
        http
          .get<PageResp<Recording>>('/remote/recordings', {
            query: {
              keyword: filters.keyword || undefined,
              startedAfter: filters.start ? Date.parse(filters.start) : undefined,
              startedBefore: filters.end ? Date.parse(filters.end) + 59_999 : undefined,
              page: pageIndex + 1,
              pageSize
            },
            signal
          })
          .then(page => ({
            ...page,
            list: page.list.map(row => ({
              ...row,
              id: row.recordingId,
              name: `${row.deviceName} · ${row.recordingId}`
            }))
          }))
    }),
    [session, filters]
  )
  const buildColumns = useCallback(
    (): ColumnDef<DataTableFeatures, RecordingRow>[] => [
      ...(batch && canManage ? [pageSelectionColumn<RecordingRow>('录像', picked, pick, undefined, canDelete)] : []),
      { accessorKey: 'deviceName', header: '设备名称' },
      { accessorKey: 'deviceAddress', header: '地址' },
      { accessorKey: 'protocol', header: '协议', cell: ({ row }) => row.original.protocol.toUpperCase() },
      { accessorKey: 'username', header: '操作人' },
      {
        accessorKey: 'startedAt',
        header: '开始时间',
        cell: ({ row }) => new Date(row.original.startedAt).toLocaleString()
      },
      {
        accessorKey: 'finishedAt',
        header: '结束时间',
        cell: ({ row }) => (row.original.finishedAt ? new Date(row.original.finishedAt).toLocaleString() : '—')
      },
      { accessorKey: 'state', header: '状态', cell: ({ row }) => labels[row.original.state] ?? row.original.state },
      {
        id: 'actions',
        header: '操作',
        cell: ({ row }) => (
          <div className="flex items-center gap-2">
            {canPlay && row.original.playbackAvailable && (
              <Button variant="link" onClick={() => void open(row.original)}>
                查看回放
              </Button>
            )}
            {canPlay && row.original.playbackAvailable && (
              <Button variant="link" onClick={() => void open(row.original, true)}>
                导出
              </Button>
            )}
            {canAudit && (
              <Button
                variant="link"
                className="text-blue-600 dark:text-blue-400"
                onClick={() => setAuditing(row.original)}
              >
                内容审计
              </Button>
            )}
            {canManage && ['COMPLETED', 'PENDING_REPLICATION'].includes(row.original.state) && (
              <Button
                variant="link"
                onClick={() => {
                  setNotice('')
                  setRetention(row.original.id)
                }}
              >
                申请保留
              </Button>
            )}
            {canManage && canDelete(row.original) && (
              <Button variant="link" onClick={() => setQueue([row.original.id])}>
                删除
              </Button>
            )}
            {!canAudit &&
              !(canManage && canDelete(row.original)) &&
              !(canPlay && row.original.playbackAvailable) &&
              '—'}
          </div>
        )
      }
    ],
    [batch, canManage, picked, canPlay, canAudit, open]
  )
  const { table, query, resetPage } = useListTable<RecordingRow, PageResp<RecordingRow>>({
    buildQuery,
    buildColumns,
    getRowId: row => row.recordingId,
    showPreviousRows: false
  })
  return (
    <>
      <ListPageCard
        title="录像回放"
        fullscreen={fullscreen}
        actions={
          canManage && (
            <BatchActions
              active={batch}
              toggle={() => {
                setBatch(!batch)
                pick([])
              }}
              canDelete={picked.length > 0 && picked.length <= 100}
              remove={() => setQueue([...picked])}
            />
          )
        }
        filters={
          <form
            className="flex flex-wrap items-center gap-2"
            onSubmit={event => {
              event.preventDefault()
              setFilters({ ...draft, keyword: draft.keyword.trim() })
              pick([])
              resetPage()
            }}
          >
            <Input
              aria-label="搜索录像"
              placeholder="设备名称、地址、操作人或协议"
              className="w-64"
              maxLength={64}
              value={draft.keyword}
              onChange={e => setDraft({ ...draft, keyword: e.target.value })}
            />
            <label className="flex items-center gap-2">
              从
              <Input
                className="w-auto"
                aria-label="录像开始时间"
                type="datetime-local"
                max={draft.end || undefined}
                value={draft.start}
                onChange={e => setDraft({ ...draft, start: e.target.value })}
              />
            </label>
            <label className="flex items-center gap-2">
              至
              <Input
                className="w-auto"
                aria-label="录像截止时间"
                type="datetime-local"
                min={draft.start || undefined}
                value={draft.end}
                onChange={e => setDraft({ ...draft, end: e.target.value })}
              />
            </label>
            <Button type="submit">查询</Button>
            <Button
              type="button"
              variant="outline"
              onClick={() => {
                setDraft(empty)
                setFilters(empty)
                pick([])
                resetPage()
              }}
            >
              重置
            </Button>
          </form>
        }
      >
        <DataTable
          table={table}
          isLoading={query.isPending}
          isError={query.isError}
          isShowingPreviousRows={false}
          onRetry={() => void query.refetch()}
        />
      </ListPageCard>
      {notice && <p role="status">{notice}</p>}
      {session && canManage && target && (
        <Dialog
          open
          onOpenChange={v => {
            if (!v) {
              setQueue([])
              setRetention(null)
            }
          }}
        >
          <DialogContent>
            <DialogHeader>
              <DialogTitle>{retention ? '申请限期保留录像来源' : '确认删除录像'}</DialogTitle>
              <DialogDescription>
                {retention
                  ? '期限必须超过当前有效期，最长 30 天。申请由存储服务执行。'
                  : '将删除这条录像的原文件、回放和内容审计。每条录像均需单独确认，关闭将停止后续操作。'}
              </DialogDescription>
            </DialogHeader>
            <ReviewForm
              key={`${retention ? 'hold' : 'delete'}:${target}`}
              session={session}
              scope={`remote.recording.${retention ? 'hold' : 'delete'}:${target}`}
              title={retention ? '提交保留申请' : '确认删除此录像'}
              disabled={false}
              send={async (form, authorizationToken) => {
                const id = target
                const signal = getSessionSignal()
                if (retention) {
                  const days = Number(form.get('days'))
                  if (!Number.isInteger(days) || days < 1 || days > 30) throw new Error('保留期限必须为 1 至 30 天')
                  const res = await http.post<{ state: string }>(
                    `/remote/recordings/${encodeURIComponent(id)}/hold`,
                    { untilMs: Date.now() + days * 86400000, authorizationToken },
                    { signal, silent: true, skipAuthRefresh: true }
                  )
                  signal.throwIfAborted()
                  if (res.state !== 'pending') throw new Error('未收到保留申请的受理回执')
                  setNotice(`录像 ${id} 的保留申请已受理，等待存储服务执行。`)
                  setRetention(null)
                  return
                }
                await http.del(`/remote/recordings/${encodeURIComponent(id)}`, {
                  body: { authorizationToken },
                  signal,
                  silent: true,
                  skipAuthRefresh: true
                })
                signal.throwIfAborted()
                pick(prev => prev.filter(x => x !== id))
                setQueue(prev => (prev === queue ? prev.slice(1) : prev))
                void query.refetch()
              }}
            >
              <p>
                当前录像：{target}
                {!retention && `；待处理 ${queue.length} 条。`}
              </p>
              {retention && (
                <label>
                  从现在起保留（天）
                  <Input name="days" type="number" min="1" max="30" step="1" defaultValue="14" required />
                </label>
              )}
            </ReviewForm>
          </DialogContent>
        </Dialog>
      )}
      {canPlay && player && (
        <RecordingPlayer
          {...player}
          close={() => {
            request.current?.abort()
            setPlayer(null)
          }}
        />
      )}
      {session && canAudit && auditing && (
        <ContentAudit
          key={`${session}:${auditing.recordingId}`}
          id={auditing.recordingId}
          session={session}
          title={`${auditing.deviceName} · ${auditing.username}`}
          close={() => setAuditing(null)}
        />
      )}
    </>
  )
}
