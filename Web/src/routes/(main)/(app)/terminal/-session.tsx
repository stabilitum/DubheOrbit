import { useQuery } from '@tanstack/react-query'
import { useEffect, useEffectEvent, useRef, useState } from 'react'

import { createPortal } from 'react-dom'

import { Popover, PopoverContent, PopoverTrigger, PopoverTitle } from '@/components/ui/popover'
import type { Transfer } from '@/lib/terminal-transfers'
import { FilterSelect } from '@/components/filter-select'
import { CopyButton } from '@/components/copy-button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger
} from '@/components/ui/dropdown-menu'
import { Textarea } from '@/components/ui/textarea'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogTitle } from '@/components/ui/dialog'
import { operationAuthorization } from '@/components/platform-verification'
import { getSessionId, getSessionSignal } from '@/lib/auth-session'
import { http } from '@/lib/http'
import {
  isDatabaseSessionId,
  isTerminalSessionId,
  readTerminalGrant,
  type TerminalGrant,
  type WorkspaceGrant
} from '@/lib/terminal-protocol'

import { usePermission } from '@/hooks/use-permission'
import { IamPermissions } from '@/security/iam-permissions'
import { FtpBrowser } from './-ftp-browser'

// 通道断开和用户关闭标签可能同时发生；释放失败后仍允许显式关闭重试。
const closing = new WeakSet<object>()

/** 显式关闭用服务端登记的会话 ID，不向下一次登录重放关闭请求。 */
export function closeTerminal(grant: { sessionId?: unknown } | null, owner: string | null) {
  if (owner && owner === getSessionId() && isTerminalSessionId(grant?.sessionId) && !closing.has(grant)) {
    closing.add(grant)
    void http
      .del(`/remote/sessions/${encodeURIComponent(grant.sessionId)}`, { silent: true, skipAuthRefresh: true })
      .catch(() => closing.delete(grant))
  }
}

export function closeWorkspaceTab(grant: WorkspaceGrant, owner: string | null) {
  if (!('kind' in grant)) return closeTerminal(grant, owner)
  if (owner && owner === getSessionId() && isDatabaseSessionId(grant.sessionId)) {
    void http
      .del(`/remote/database-tabs/${grant.sessionId}`, { silent: true, skipAuthRefresh: true })
      .catch(() => undefined)
  }
}

const driverStatus: Record<string, string> = {
  missing_driver: '缺少厂商驱动，请联系平台管理员导入。',
  workspace_disabled: '平台未启用数据库工作台。',
  driver_disabled: '平台已停用此驱动。',
  unsupported: '此连接预设尚未开放工作台。'
}

export function ConnectDialog({
  device,
  protocol: initialProtocol,
  protocols = [initialProtocol],
  reuse,
  done,
  cancel
}: {
  device: { id: string; name: string }
  protocol: string
  protocols?: string[]
  reuse: (protocol: string) => boolean
  done: (grant: WorkspaceGrant) => void
  cancel: () => void
}) {
  const [protocol, selectProtocol] = useState(initialProtocol)
  const [stage, setStage] = useState('')
  const pending = Boolean(stage)
  const automatic = protocols.length === 1
  const started = useRef(false)
  const authorization = useRef<AbortController | null>(null)
  const pendingRef = useRef(false)
  const lifetime = useRef(true)
  const [error, setError] = useState('')
  const owner = getSessionId()
  const database = protocol.startsWith('db:')
  const availability = useQuery({
    queryKey: ['database-availability', owner, protocol],
    enabled: database,
    staleTime: 0,
    retry: false,
    queryFn: ({ signal }) =>
      http.get<{ status: string }>('/remote/database-availability', { query: { protocol }, signal })
  })
  const available = !database || availability.data?.status === 'available'
  const challenge = operationAuthorization(owner)
  useEffect(() => {
    lifetime.current = true
    return () => {
      lifetime.current = false
      authorization.current?.abort()
    }
  }, [])
  async function connect() {
    if (pendingRef.current) return
    if (!owner || !challenge.ready) return setError('登录身份已变更，请刷新工作区')
    if (!available || !protocols.includes(protocol)) return setError('当前连接方式不可用')
    if (reuse(protocol)) return
    const controller = new AbortController()
    authorization.current = controller
    const signal = getSessionSignal()
    const valid = () => !signal.aborted && lifetime.current && getSessionId() === owner
    pendingRef.current = true
    setStage('正在授权…')
    setError('')
    try {
      const authorizationToken = await challenge.authorize(
        `remote.session.open:${device.id}`,
        AbortSignal.any([signal, controller.signal])
      )
      if (!valid() || controller.signal.aborted) return
      // 创建请求已发出时仍接收结果，以便释放取消之后到达的会话。
      setStage('正在连接…')
      if (database) {
        const reply = await http.post<{ sessionId: string }>(
          '/remote/database-tabs',
          { deviceId: device.id, protocol, authorizationToken },
          { silent: true, skipAuthRefresh: true, signal }
        )
        if (!isDatabaseSessionId(reply.sessionId)) throw new Error('数据库连接响应无效')
        const grant = { kind: 'database' as const, device, protocol, sessionId: reply.sessionId }
        if (valid()) done(grant)
        else closeWorkspaceTab(grant, owner)
        return
      }
      const grant = await http.post<TerminalGrant>(
        '/remote/sessions',
        { deviceId: device.id, protocol, authorizationToken },
        { silent: true, skipAuthRefresh: true, signal }
      )
      try {
        if (valid()) done(readTerminalGrant(grant, device.id, protocol))
        else closeTerminal(grant, owner)
      } catch (cause) {
        closeTerminal(grant, owner)
        throw cause
      }
    } catch (reason) {
      if (valid()) {
        setError(reason instanceof Error ? reason.message : '打开连接失败')
      }
    } finally {
      pendingRef.current = false
      if (valid()) setStage('')
    }
  }
  const autoConnect = useEffectEvent(connect)
  useEffect(() => {
    if (!automatic || !available || started.current || availability.isFetching) return
    const timer = window.setTimeout(() => {
      started.current = true
      void autoConnect()
    }, 0)
    return () => window.clearTimeout(timer)
  }, [automatic, available, availability.isFetching])

  function dismiss() {
    lifetime.current = false
    authorization.current?.abort()
    cancel()
  }
  return (
    <Dialog
      open
      onOpenChange={open => {
        if (!open) dismiss()
      }}
    >
      <DialogContent>
        <DialogTitle>连接 {device.name}</DialogTitle>
        <form
          className="grid gap-4"
          onSubmit={event => {
            event.preventDefault()
            void connect()
          }}
        >
          {!automatic && (
            <fieldset disabled={pending}>
              <FilterSelect
                label="连接方式"
                value={protocol}
                options={protocols.map(value => ({ value, label: value.toUpperCase() }))}
                onValueChange={value => {
                  if (value && protocols.includes(value)) {
                    setError('')
                    selectProtocol(value)
                  }
                }}
              />
            </fieldset>
          )}
          {!available && (
            <div role="status">
              {availability.isPending
                ? '正在读取驱动状态…'
                : (driverStatus[availability.data?.status ?? ''] ?? '无法确认驱动状态。')}
              <Button type="button" variant="link" onClick={() => void availability.refetch()}>
                刷新状态
              </Button>
            </div>
          )}
          {stage && <p role="status">{stage}</p>}
          {error && (
            <p role="alert" className="text-destructive">
              {error}
            </p>
          )}
          <div className="flex justify-end gap-2">
            <Button type="button" variant="outline" onClick={dismiss}>
              取消
            </Button>
            {(!automatic || error) && (
              <Button type="submit" disabled={pending || !available || availability.isFetching}>
                {error ? '重试' : '连接'}
              </Button>
            )}
          </div>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function TaskCenter({ tasks }: { tasks: Transfer[] }) {
  const front = tasks.find(t => t.state === '传输中' || t.state === '等待中')
  return (
    <Popover>
      <PopoverTrigger aria-label="任务中心" className="flex max-w-72 items-center gap-2 px-2 py-1">
        {front ? (
          <>
            <span className="truncate" title={front.name}>
              {front.direction} · {front.name}
            </span>
            <progress className="w-16 shrink-0" value={front.bytes} max={front.total || 1} />
          </>
        ) : (
          '任务中心'
        )}
      </PopoverTrigger>
      <PopoverContent side="top" align="end">
        <PopoverTitle>文件传输任务</PopoverTitle>
        {!tasks.length ? (
          <p>暂无传输任务</p>
        ) : (
          <ol className="max-h-64 space-y-2 overflow-y-auto">
            {tasks.map(t => (
              <li key={t.id}>
                <p className="truncate" title={t.name}>
                  {t.direction} · {t.name}
                </p>
                <p>
                  {t.state} · {t.bytes.toLocaleString()} / {t.total.toLocaleString()} 字节
                </p>
              </li>
            ))}
          </ol>
        )}
      </PopoverContent>
    </Popover>
  )
}

export function TerminalPane({
  grant,
  active,
  footer,
  onState,
  reconnect,
  disconnect
}: {
  grant: TerminalGrant
  active: boolean
  footer: HTMLElement | null
  onState: (state: 'connected' | 'failed' | 'disconnected') => void
  reconnect: () => void
  disconnect: () => void
}) {
  const reportState = useEffectEvent(onState)
  const [failed, setFailed] = useState(false)
  const host = useRef<HTMLDivElement>(null)
  const [pasteText, setPasteText] = useState<string | null>(null)
  const [connected, setConnected] = useState(false)
  const [browse, setBrowse] = useState(false)
  const filesAllowed = usePermission().hasPermission(IamPermissions.remoteFiles) && grant.fileBrowser && connected
  const [transferReady, setTransferReady] = useState(false)
  const [tasks, setTasks] = useState<Transfer[]>([])
  const controller = useRef<ReturnType<typeof import('@/lib/terminal-display').mountTerminal> | undefined>(undefined)
  useEffect(() => {
    if (!active) {
      setBrowse(false)
      controller.current?.releaseKeys()
      setPasteText(null)
    }
  }, [active])
  const [status, setStatus] = useState('正在连接…')
  useEffect(() => {
    const element = host.current
    const owner = getSessionId()
    const signal = getSessionSignal()
    let alive = true
    let receivedFrame = false
    void import('@/lib/terminal-display')
      .then(({ mountTerminal }) => {
        if (alive && element && !signal.aborted)
          controller.current = mountTerminal(
            element,
            grant,
            signal,
            message => {
              if (alive) setStatus(message)
            },
            rows => {
              if (alive) setTasks(rows)
            },
            text => {
              if (alive) setPasteText(text)
            },
            ready => {
              if (alive) {
                reportState(ready ? 'connected' : receivedFrame ? 'disconnected' : 'failed')
                receivedFrame ||= ready
                setFailed(!ready)
                setConnected(ready)
                if (!ready) {
                  // 通道在 Gateway 接管前失败时，服务端仍可能保留已创建的会话。
                  if (!signal.aborted) closeTerminal(grant, owner)
                  setBrowse(false)
                  setPasteText(null)
                }
              }
            },
            available => {
              if (alive) setTransferReady(available)
            }
          )
      })
      .catch(() => {
        if (alive && !signal.aborted) {
          closeTerminal(grant, owner)
          reportState('failed')
          setFailed(true)
          setStatus('无法初始化远程画布')
        }
      })
    return () => {
      alive = false
      controller.current?.dispose()
      controller.current = undefined
    }
  }, [grant])
  return (
    <div
      hidden={!active}
      className={active ? 'flex min-h-0 flex-1 flex-col' : 'hidden'}
      role="tabpanel"
      aria-label={grant.device.name}
    >
      <div className="relative min-h-0 flex-1">
        <div ref={host} className="absolute inset-0 overflow-auto bg-black" />
        {!connected && (
          <div className="absolute inset-0 flex flex-col items-center justify-center gap-3 bg-background">
            <span>{status}</span>
            {failed && <Button onClick={reconnect}>重试连接</Button>}
          </div>
        )}
      </div>
      {active &&
        footer &&
        createPortal(
          <>
            <span role="status">{status}</span>
            <span className="ml-auto flex items-center gap-2">
              <Button
                size="sm"
                variant="ghost"
                disabled={!connected}
                onClick={() => setPasteText(controller.current?.clipboard.last() ?? '')}
              >
                剪贴板
              </Button>
              {filesAllowed && (
                <Button size="sm" variant="ghost" onClick={() => setBrowse(true)}>
                  文件浏览
                </Button>
              )}
              {(transferReady || tasks.length > 0) && <TaskCenter tasks={tasks} />}
              <DropdownMenu>
                <DropdownMenuTrigger render={<Button size="sm" variant="ghost" />}>会话操作</DropdownMenuTrigger>
                <DropdownMenuContent side="top" align="end">
                  <DropdownMenuItem onClick={reconnect}>重新连接</DropdownMenuItem>
                  <DropdownMenuItem onClick={disconnect}>断开连接</DropdownMenuItem>
                  <DropdownMenuSeparator />
                  {(
                    [
                      ['fit', '自动适应'],
                      ['native', '原生尺寸'],
                      ['larger', '放大'],
                      ['smaller', '缩小']
                    ] as const
                  ).map(([mode, label]) => (
                    <DropdownMenuItem
                      key={mode}
                      disabled={!connected}
                      onClick={() => controller.current?.viewport(mode)}
                    >
                      {label}
                    </DropdownMenuItem>
                  ))}
                  <DropdownMenuSeparator />
                  {(
                    [
                      ['smooth', '流畅'],
                      ['balanced', '均衡'],
                      ['sharp', '清晰']
                    ] as const
                  ).map(([mode, label]) => (
                    <DropdownMenuItem
                      key={mode}
                      disabled={!connected}
                      onClick={() => controller.current?.quality(mode)}
                    >
                      {label}
                    </DropdownMenuItem>
                  ))}
                  <DropdownMenuSeparator />
                  <DropdownMenuItem disabled={!connected} onClick={() => controller.current?.combination('attention')}>
                    Ctrl + Alt + Del
                  </DropdownMenuItem>
                  <DropdownMenuItem disabled={!connected} onClick={() => controller.current?.combination('run')}>
                    Win + R
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </span>
          </>,
          footer
        )}
      {filesAllowed && (
        <FtpBrowser
          key={grant.sessionId}
          session={grant.sessionId}
          open={active && browse}
          close={() => setBrowse(false)}
        />
      )}
      {active && pasteText !== null && (
        <Dialog
          open
          onOpenChange={open => {
            if (!open) setPasteText(null)
          }}
        >
          <DialogContent>
            <DialogTitle>会话剪贴板</DialogTitle>
            <label>
              文本
              <Textarea
                className="min-h-32"
                maxLength={262144}
                value={pasteText}
                onChange={e => setPasteText(e.target.value)}
              />
            </label>
            <p>确认后会将全文粘贴到当前连接；多行命令可能立即执行。</p>
            <CopyButton value={pasteText} label="复制到本机" successMessage="已复制到本机" />
            <Button
              disabled={!connected || !pasteText}
              onClick={() => {
                if (!controller.current?.clipboard.send(pasteText)) return
                setPasteText(null)
                controller.current?.focus()
              }}
            >
              确认粘贴
            </Button>
          </DialogContent>
        </Dialog>
      )}
    </div>
  )
}
