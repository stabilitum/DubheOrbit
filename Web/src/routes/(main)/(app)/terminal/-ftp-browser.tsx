import { LoadingState } from '@/components/loading-state'
import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { EntityDrawer } from '@/components/entity-drawer'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Progress } from '@/components/ui/progress'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { getSessionSignal } from '@/lib/auth-session'
import { childPath, listDirectory, transferEntries } from '@/lib/terminal-ftp'
import { formatFileSize } from '../system/file/-components/file-display'

export function FtpBrowser({ session, open, close }: { session: string; open: boolean; close: () => void }) {
  const [path, navigate] = useState('.')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [progress, show] = useState<{ name: string; count: number; total: number } | null>(null)
  const [bytes, setBytes] = useState<{ forwarded: number; size: number } | null>(null)
  const transfer = useRef<AbortController | null>(null)
  const mounted = useRef(false)
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      transfer.current?.abort()
    }
  }, [])
  const query = useQuery({
    queryKey: ['ftp-directory', session, path],
    enabled: open,
    gcTime: 0,
    retry: false,
    queryFn: ({ signal }) => listDirectory(session, path, signal)
  })
  async function upload(items: Array<File | FileSystemEntry>) {
    if (transfer.current || !items.length || !query.isSuccess) return
    const controller = new AbortController()
    transfer.current = controller
    const owner = getSessionSignal()
    const signal = AbortSignal.any([controller.signal, owner])
    setError('')
    setBusy(true)
    setBytes(null)
    show(null)
    try {
      await transferEntries(
        session,
        path,
        items,
        signal,
        (name, count, total) => {
          if (!mounted.current || signal.aborted) return
          setBytes(null)
          show({ name, count, total })
        },
        (forwarded, size) => {
          if (mounted.current && !signal.aborted) setBytes({ forwarded, size })
        }
      )
    } catch (reason) {
      if (mounted.current)
        setError(
          signal.aborted ? '传输已取消，已确认的项目保留。' : reason instanceof Error ? reason.message : '上传失败'
        )
    } finally {
      transfer.current = null
      if (mounted.current && !owner.aborted) {
        setBytes(null)
        setBusy(false)
        void query.refetch()
      }
    }
  }
  const go = (next: string) => {
    navigate(next)
    setError('')
    show(null)
  }
  return (
    <EntityDrawer open={open} onClose={close} title="文件浏览 · FTP">
      <section
        className="flex min-h-0 flex-1 flex-col gap-3 p-4"
        onDragOver={e => e.preventDefault()}
        onDrop={e => {
          e.preventDefault()
          e.stopPropagation()
          const entries = Array.from(e.dataTransfer.items).flatMap<FileSystemEntry | File>(i => {
            const item = i.webkitGetAsEntry?.() ?? i.getAsFile()
            return item ? [item] : []
          })
          void upload(entries.length ? entries : Array.from(e.dataTransfer.files))
        }}
      >
        <p className="break-all" aria-label="当前目录">
          /{path === '.' ? '' : path}
        </p>
        <label>
          上传文件或拖入文件夹
          <Input
            type="file"
            multiple
            disabled={!query.isSuccess || busy}
            onChange={e => {
              const files = Array.from(e.target.files ?? [])
              e.target.value = ''
              void upload(files)
            }}
          />
        </label>
        <div className="min-h-0 flex-1 overflow-auto">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>名称</TableHead>
                <TableHead>大小</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {path !== '.' && (
                <TableRow>
                  <TableCell>
                    <Button
                      size="sm"
                      variant="ghost"
                      disabled={busy}
                      aria-label="返回上级目录"
                      onClick={() => go(path.split('/').slice(0, -1).join('/') || '.')}
                    >
                      ...
                    </Button>
                  </TableCell>
                  <TableCell />
                </TableRow>
              )}
              {!query.isError &&
                query.data?.map(row => (
                  <TableRow key={row.name}>
                    <TableCell className="break-all">
                      {row.directory ? (
                        <Button variant="link" disabled={busy} onClick={() => go(childPath(path, row.name))}>
                          {row.name}/
                        </Button>
                      ) : (
                        row.name
                      )}
                    </TableCell>
                    <TableCell>{row.directory ? '—' : formatFileSize(row.size)}</TableCell>
                  </TableRow>
                ))}
            </TableBody>
          </Table>
          {query.isPending && <LoadingState label="正在读取目录…" />}
          {query.isError && (
            <p role="alert">
              {query.error.message}{' '}
              <Button variant="link" onClick={() => void query.refetch()}>
                重试
              </Button>
            </p>
          )}
          {query.isSuccess && !query.data.length && <p>空目录</p>}
        </div>
        {(busy || progress) && (
          <div role="status" className="grid gap-2">
            <span className="break-all">
              {progress ? `${progress.name} · 远端已确认 ${progress.count}/${progress.total} 项` : '正在准备传输…'}
            </span>
            {bytes ? (
              <>
                <span>
                  已转交执行器 {formatFileSize(bytes.forwarded)} / {formatFileSize(bytes.size)}
                  {bytes.forwarded === bytes.size && '，等待远端确认'}
                </span>
                <Progress aria-label="当前文件发送进度" value={Math.min(99, (100 * bytes.forwarded) / bytes.size)} />
              </>
            ) : (
              <Progress aria-label="远端确认进度" value={progress ? (100 * progress.count) / progress.total : null} />
            )}
            {busy && (
              <Button variant="outline" onClick={() => transfer.current?.abort()}>
                取消传输
              </Button>
            )}
          </div>
        )}
        {error && <p role="alert">{error}</p>}
      </section>
    </EntityDrawer>
  )
}
