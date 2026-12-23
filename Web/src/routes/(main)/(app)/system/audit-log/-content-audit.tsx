import { LoadingState } from '@/components/loading-state'
import { useEffect, useRef, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Empty, EmptyDescription } from '@/components/ui/empty'
import { formatFileSize } from '../file/-components/file-display'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import {
  auditPage,
  readAuditEvent,
  type AuditFileDestination,
  type AuditPage,
  type AuditRow,
  type Cursor,
  type Detail
} from '@/lib/api/recording-audit'
import { canSaveRecordingFile } from '@/lib/api/recording-file'
import { getSessionSignal } from '@/lib/auth-session'
import { ApiError } from '@/lib/http'

const labels: Record<string, string> = {
  CLIPBOARD: '剪贴板',
  FILE: '文件',
  INPUT: '输入',
  PASTE: '粘贴',
  COMMAND_CANDIDATE: '命令候选',
  SOURCE_GAP: '来源缺口',
  client_to_server: '本机 → 远端',
  server_to_client: '远端 → 本机',
  complete: '完整',
  partial: '部分覆盖',
  processing: '正在解析',
  disabled: '未启用',
  unavailable: '不可用',
  unsupported: '不支持',
  oversized: '超出限制',
  invalid: '数据无效'
}
const label = (value: string) => labels[value] ?? '未知'
const time = (value: number) => new Date(value).toLocaleString('zh-CN', { hour12: false })

export function ContentAudit({
  id,
  title,
  session,
  close
}: {
  id: string
  title: string
  session: string
  close: () => void
}) {
  const [page, setPage] = useState<AuditPage | null>(null)
  const [trail, setTrail] = useState<(Cursor | undefined)[]>([undefined])
  const [detail, setDetail] = useState<{ row: AuditRow; value: Detail } | null>(null)
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  const pending = useRef<AbortController | null>(null)
  useEffect(() => {
    const controller = new AbortController()
    const signal = AbortSignal.any([controller.signal, getSessionSignal()])
    pending.current = controller
    setPage(null)
    setDetail(null)
    setTrail([undefined])
    setMessage('')
    setBusy(true)
    void Promise.resolve()
      .then(async () => {
        signal.throwIfAborted()
        const result = await auditPage(id, session, signal)
        signal.throwIfAborted()
        setPage(result)
      })
      .catch(error => {
        if (!signal.aborted) setMessage(error instanceof Error ? error.message : '读取审计失败')
      })
      .finally(() => {
        if (pending.current === controller) {
          pending.current = null
          if (!signal.aborted) setBusy(false)
        }
      })
    return () => {
      controller.abort()
      pending.current?.abort()
      pending.current = null
    }
  }, [id, session])

  async function run(action: (signal: AbortSignal) => Promise<void>) {
    if (pending.current) return
    const controller = new AbortController()
    pending.current = controller
    const signal = AbortSignal.any([controller.signal, getSessionSignal()])
    setMessage('')
    setBusy(true)
    try {
      await action(signal)
    } catch (error) {
      if (!signal.aborted && !(error instanceof DOMException && error.name === 'AbortError')) {
        if (error instanceof ApiError && [401, 403, 404].includes(error.status ?? 0)) {
          setPage(null)
          setDetail(null)
          setTrail([undefined])
        }
        setMessage(error instanceof Error ? error.message : '读取审计失败')
      }
    } finally {
      if (pending.current === controller) {
        pending.current = null
        if (!signal.aborted) setBusy(false)
      }
    }
  }
  function navigate(next: (Cursor | undefined)[]) {
    void run(async signal => {
      const result = await auditPage(id, session, signal, next.at(-1))
      signal.throwIfAborted()
      setPage(result)
      setTrail(next)
      setDetail(null)
    })
  }
  function action(row: AuditRow, purpose: 'view' | 'copy' | 'download', saveAs?: AuditFileDestination) {
    void run(async signal => {
      const value = await readAuditEvent(id, session, row, purpose, signal, saveAs)
      signal.throwIfAborted()
      if (purpose === 'view') setDetail({ row, value })
      if (purpose === 'download' && saveAs) setMessage('文件已保存')
      if (purpose === 'copy') {
        if (typeof value.body !== 'string') throw new Error('此事件没有可复制的原文')
        await navigator.clipboard.writeText(value.body)
        if (!signal.aborted) setMessage('已复制')
      }
    })
  }
  const canSaveDetail =
    detail?.row.kind === 'FILE' && detail.row.bodyAvailable && !detail.value.metadataOnly && canSaveRecordingFile()
  const dismiss = () => {
    pending.current?.abort()
    close()
  }
  return (
    <>
      <Dialog
        open
        onOpenChange={open => {
          if (!open) dismiss()
        }}
      >
        <DialogContent
          className={page ? 'flex h-[86dvh] w-[94vw] max-w-[94vw] flex-col overflow-hidden sm:max-w-[94vw]' : undefined}
        >
          <DialogHeader>
            <DialogTitle>录像内容审计</DialogTitle>
            <DialogDescription>{title}</DialogDescription>
          </DialogHeader>
          {!page ? (
            busy ? (
              <LoadingState label="正在读取审计…" />
            ) : (
              <Button variant="outline" onClick={() => navigate([undefined])}>
                重试读取审计
              </Button>
            )
          ) : (
            <Tabs defaultValue="clipboard" className="flex min-h-0 flex-1 flex-col">
              <TabsList variant="line" aria-label="审计视图">
                <TabsTrigger value="clipboard">剪贴板审计</TabsTrigger>
                <TabsTrigger value="flow">操作流程图</TabsTrigger>
              </TabsList>
              <TabsContent value="clipboard" className="flex min-h-0 flex-col gap-3">
                <div className="flex items-center justify-between">
                  <span>采集状态：{label(page.coverage)}</span>
                  <Button variant="outline" disabled={busy} onClick={() => navigate(trail)}>
                    刷新
                  </Button>
                </div>
                <div className="min-h-0 flex-1 overflow-auto">
                  <Table className="table-fixed">
                    <TableHeader>
                      <TableRow>
                        <TableHead className="w-36">时间</TableHead>
                        <TableHead className="w-24">事件</TableHead>
                        <TableHead className="w-28">方向</TableHead>
                        <TableHead>原文</TableHead>
                        <TableHead className="w-32">操作</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {page.events.map(row => (
                        <TableRow key={`${row.object}:${row.ordinal}`}>
                          <TableCell>{time(row.timestampMs)}</TableCell>
                          <TableCell>{label(row.kind)}</TableCell>
                          <TableCell>{label(row.direction)}</TableCell>
                          <TableCell className="truncate">
                            {row.body ?? (row.kind === 'FILE' ? '文件' : row.bodyAvailable ? '在属性中查看' : '未采集')}
                          </TableCell>
                          <TableCell>
                            <div className="flex gap-1">
                              {row.bodyAvailable && ['FILE', 'CLIPBOARD'].includes(row.kind) && (
                                <Button
                                  variant="link"
                                  className="p-0"
                                  disabled={busy}
                                  onClick={() => action(row, row.kind === 'FILE' ? 'download' : 'copy')}
                                >
                                  {row.kind === 'FILE' ? '下载' : '复制'}
                                </Button>
                              )}
                              <Button
                                variant="link"
                                className="p-0"
                                disabled={busy}
                                onClick={() => action(row, 'view')}
                              >
                                属性
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      ))}
                      {page.events.length === 0 && (
                        <TableRow>
                          <TableCell colSpan={5}>本页没有已采集的事件</TableCell>
                        </TableRow>
                      )}
                    </TableBody>
                  </Table>
                </div>
                <div className="flex items-center justify-end gap-2">
                  <Button
                    variant="outline"
                    disabled={busy || trail.length === 1}
                    onClick={() => navigate(trail.slice(0, -1))}
                  >
                    上一页
                  </Button>
                  第 {trail.length} 页
                  <Button
                    variant="outline"
                    disabled={busy || !page.next}
                    onClick={() => {
                      if (page.next) navigate([...trail, page.next])
                    }}
                  >
                    下一页
                  </Button>
                </div>
              </TabsContent>
              <TabsContent value="flow">
                <Empty>
                  <EmptyDescription>操作流程图暂未配置</EmptyDescription>
                </Empty>
              </TabsContent>
            </Tabs>
          )}
          {!detail && message && <p role="status">{message}</p>}
        </DialogContent>
      </Dialog>
      {detail && (
        <Dialog
          open
          onOpenChange={open => {
            if (!open) {
              pending.current?.abort()
              pending.current = null
              setBusy(false)
              setMessage('')
              setDetail(null)
            }
          }}
        >
          <DialogContent className="max-h-[80dvh] overflow-auto sm:max-w-xl">
            <DialogHeader>
              <DialogTitle>事件属性</DialogTitle>
              <DialogDescription>
                {label(detail.row.kind)} · {time(detail.row.timestampMs)}
              </DialogDescription>
            </DialogHeader>
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2">
              <dt>方向</dt>
              <dd>{label(detail.row.direction)}</dd>
              <dt>采集状态</dt>
              <dd>{label(detail.row.completeness)}</dd>
              <dt>粘贴位置</dt>
              <dd>协议未提供目标应用或路径</dd>
              <dt>来源帧</dt>
              <dd>
                {detail.value.firstFrame ?? '—'} 至 {detail.value.endFrameExclusive ?? '—'}（不含末帧）
              </dd>
              {detail.row.kind === 'FILE' && (
                <>
                  <dt>文件名</dt>
                  <dd>{detail.value.fileName || '未采集'}</dd>
                  <dt>采集文件大小</dt>
                  <dd>{detail.value.fileBytes != null ? formatFileSize(detail.value.fileBytes) : '未采集'}</dd>
                  <dt>内容类型</dt>
                  <dd>{detail.value.mimeType || '未采集'}</dd>
                </>
              )}
              {(detail.value.reason || detail.row.reason) && (
                <>
                  <dt>采集说明</dt>
                  <dd>{detail.value.reason || detail.row.reason}</dd>
                </>
              )}
            </dl>
            {message && <p role="status">{message}</p>}
            {canSaveDetail && (
              <Button
                variant="outline"
                disabled={busy}
                onClick={() =>
                  action(detail.row, 'download', { name: detail.value.fileName, bytes: detail.value.fileBytes })
                }
              >
                流式另存为
              </Button>
            )}
            {detail.value.metadataOnly && <p>正文已不可用，仅显示保留的索引属性。</p>}
            {!detail.value.metadataOnly && detail.row.kind !== 'FILE' && (
              <pre className="break-all whitespace-pre-wrap">{detail.value.body ?? '未采集原文'}</pre>
            )}
          </DialogContent>
        </Dialog>
      )}
    </>
  )
}
