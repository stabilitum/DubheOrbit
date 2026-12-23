import { MonitorIcon, PanelLeftCloseIcon, PanelLeftOpenIcon, ServerIcon } from 'lucide-react'
import { Empty, EmptyHeader, EmptyMedia, EmptyTitle } from '@/components/ui/empty'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { LoadingState } from '@/components/loading-state'
import { Component, type ReactNode, useEffect, useRef, useState } from 'react'
import { useInfiniteQuery, useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute } from '@tanstack/react-router'

import { usePanelRef } from 'react-resizable-panels'

import { Button } from '@/components/ui/button'
import { Sheet, SheetContent, SheetHeader, SheetTitle } from '@/components/ui/sheet'
import { Table, TableBody, TableCell, TableRow } from '@/components/ui/table'
import { Input } from '@/components/ui/input'
import { FullscreenToggle } from '@/layouts/header/fullscreen-toggle'
import { usePreferencesStore } from '@/stores/preferences/preferences-provider'
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from '@/components/ui/resizable'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import type { WorkspaceGrant } from '@/lib/terminal-protocol'
import { closeWorkspaceTab, ConnectDialog, TerminalPane } from './-session'
import { DatabasePane } from './-database-pane'
import { onWorkspaceDevice, resolveWorkspaceTarget } from '@/lib/remote-workspace'

export const Route = createFileRoute('/(main)/(app)/terminal')({ component: RemotePage })

type Device = {
  id: string
  name: string
  groupId: string
  groupName: string
  preferredProtocol?: string
  protocols: string[]
}
type Directory = { canConnect: boolean; items: Device[]; nextCursor: string | null }
function readDirectory(query: { keyword?: string; cursor?: string; device?: string }, signal: AbortSignal) {
  return http.get<Directory>('/remote/directory', { query, signal })
}

function deviceQuery(session: string | null, id: string) {
  return {
    queryKey: ['remote-directory-device', session, id],
    queryFn: ({ signal }: { signal: AbortSignal }) => readDirectory({ device: id }, signal),
    staleTime: 0
  }
}

class SessionBoundary extends Component<
  { children: ReactNode; active: boolean; failed: () => void; retry: () => void },
  { failed: boolean }
> {
  state = { failed: false }
  static getDerivedStateFromError() {
    return { failed: true }
  }
  componentDidCatch() {
    this.props.failed()
  }
  render() {
    if (!this.state.failed) return this.props.children
    return this.props.active ? (
      <div className="m-auto grid gap-3">
        会话显示异常<Button onClick={this.props.retry}>重新连接</Button>
      </div>
    ) : null
  }
}

function RemotePage() {
  const session = getSessionId()
  return <DirectoryWorkspace key={session} session={session} />
}

function DirectoryWorkspace({ session }: { session: string | null }) {
  const fullscreen = usePreferencesStore(state => state.values.widget_fullscreen)
  const [footer, setFooter] = useState<HTMLElement | null>(null)
  const [drawer, setDrawer] = useState(false)
  const [keyword, search] = useState('')
  const [collapsed, collapse] = useState(false)
  const assetsPanel = usePanelRef()
  const [id, select] = useState('')
  const [tabs, setTabs] = useState<WorkspaceGrant[]>([])
  const openTabs = useRef<WorkspaceGrant[]>([])
  const phases = useRef(new Map<string, 'connecting' | 'connected' | 'failed' | 'disconnected'>())
  function reusable(tab: WorkspaceGrant) {
    const phase = phases.current.get(tab.sessionId)
    return phase === 'connecting' || phase === 'connected'
  }
  const intent = useRef(0)
  const [active, activate] = useState('')
  const [connecting, connect] = useState<{
    id: string
    name: string
    protocol: string
    protocols?: string[]
    intent: number
    replacing?: string
  } | null>(null)
  useEffect(
    () => () => {
      for (const tab of openTabs.current) closeWorkspaceTab(tab, session)
    },
    [session]
  )
  function addTab(grant: WorkspaceGrant) {
    if (connecting?.intent !== intent.current) {
      closeWorkspaceTab(grant, session)
      return
    }
    const previous = openTabs.current.find(tab =>
      connecting.replacing
        ? tab.sessionId === connecting.replacing
        : connecting.protocols && !reusable(tab) && tab.device.id === grant.device.id && tab.protocol === grant.protocol
    )
    if (previous) phases.current.delete(previous.sessionId)
    phases.current.set(grant.sessionId, 'kind' in grant ? 'connected' : 'connecting')
    openTabs.current = previous
      ? openTabs.current.map(tab => (tab === previous ? grant : tab))
      : [...openTabs.current, grant]
    if (previous) closeWorkspaceTab(previous, session)
    setTabs(openTabs.current)
    select(grant.device.id)
    activate(grant.sessionId)
    connect(null)
  }
  function closeTab(grant: WorkspaceGrant) {
    intent.current++
    phases.current.delete(grant.sessionId)
    connect(null)
    const remaining = openTabs.current.filter(tab => tab !== grant)
    openTabs.current = remaining
    setTabs(remaining)
    if (grant.sessionId === active) {
      const next = remaining.at(-1)
      activate(next?.sessionId ?? '')
      if (next) select(next.device.id)
    }
    closeWorkspaceTab(grant, session)
  }
  const cache = useQueryClient()
  function showTab(tab: string) {
    intent.current++
    connect(null)
    activate(tab)
    const current = openTabs.current.find(item => item.sessionId === tab)
    if (current) select(current.device.id)
  }
  function changeDrawer(open: boolean) {
    setDrawer(open)
    const current = openTabs.current.find(tab => tab.sessionId === active)
    if (!open && current) select(current.device.id)
  }
  function openTarget(result: Directory, deviceId: string) {
    setDrawer(false)
    const target = resolveWorkspaceTarget(result, deviceId, openTabs.current.filter(reusable))
    const protocols = result.items.find(item => item.id === deviceId)?.protocols
    if (!target) {
      if (openTabs.current.length || result.items.length) setDrawer(true)
      return
    }
    if (target.existing && protocols?.length === 1) activate(target.existing)
    else connect({ intent: intent.current, protocols, id: target.id, name: target.name, protocol: target.protocol })
  }
  useEffect(() => {
    let listening = true
    const stop = onWorkspaceDevice(id => {
      const request = ++intent.current
      connect(null)
      setDrawer(false)
      select(id)
      void cache.fetchQuery(deviceQuery(session, id)).then(
        result => {
          if (listening && request === intent.current && session && getSessionId() === session) {
            openTarget(result, id)
          }
        },
        () => {
          if (listening && request === intent.current && getSessionId() === session) setDrawer(true)
        }
      )
    })
    return () => {
      listening = false
      stop()
    }
  }, [cache, session])
  const directory = useInfiniteQuery({
    queryKey: ['remote-directory', session, keyword],
    staleTime: 0,
    refetchOnWindowFocus: true,
    refetchOnMount: true,
    initialPageParam: '',
    queryFn: ({ pageParam, signal }) => readDirectory({ keyword, cursor: pageParam }, signal),
    getNextPageParam: page => page.nextCursor ?? undefined
  })
  const details = useQuery({
    ...deviceQuery(session, id),
    enabled: !!id,
    refetchOnWindowFocus: true,
    refetchOnMount: true
  })
  const device = details.isSuccess ? details.data.items[0] : undefined
  return (
    <section
      translate="no"
      aria-label="远程工作区"
      className="flex h-full min-h-80 flex-col overflow-hidden rounded-md border"
    >
      <ResizablePanelGroup orientation="horizontal" className="min-h-0 flex-1">
        <ResizablePanel
          id="remote-assets"
          panelRef={assetsPanel}
          defaultSize="25%"
          minSize="18%"
          maxSize="55%"
          collapsible
          onResize={size => collapse(size.inPixels === 0)}
        >
          <aside
            aria-label="远程资产"
            hidden={collapsed}
            className="flex h-full min-w-0 flex-col gap-3 overflow-auto p-3"
          >
            <h2 className="font-semibold">资产</h2>
            <Input
              aria-label="搜索远程资产"
              placeholder="搜索设备或分组"
              maxLength={128}
              value={keyword}
              onChange={e => search(e.target.value)}
            />
            {directory.isError ? (
              <Button onClick={() => void directory.refetch()}>目录读取失败，重试</Button>
            ) : directory.isPending ? (
              <LoadingState label="正在读取资产…" />
            ) : (
              <>
                {directory.data.pages[0].items.length === 0 && (
                  <Empty className="border">
                    <EmptyHeader>
                      <EmptyMedia variant="icon">
                        <ServerIcon />
                      </EmptyMedia>
                      <EmptyTitle>没有符合条件的授权设备</EmptyTitle>
                    </EmptyHeader>
                  </Empty>
                )}
                <Table className="table-fixed" aria-label="设备列表">
                  <TableBody>
                    {directory.data.pages
                      .flatMap(page => page.items)
                      .map(row => (
                        <TableRow key={row.id} data-state={row.id === id ? 'selected' : undefined}>
                          <TableCell className="p-0">
                            <Button
                              size="sm"
                              variant="ghost"
                              className="w-full justify-start rounded-none"
                              onClick={() => {
                                intent.current++
                                connect(null)
                                select(row.id)
                                setDrawer(true)
                              }}
                            >
                              <ServerIcon />
                              <span className="truncate">
                                {row.groupName} / {row.name}
                              </span>
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                  </TableBody>
                </Table>
                {directory.hasNextPage && (
                  <Button disabled={directory.isFetchingNextPage} onClick={() => void directory.fetchNextPage()}>
                    更多设备
                  </Button>
                )}
              </>
            )}
          </aside>
        </ResizablePanel>
        <ResizableHandle withHandle aria-label="调整远程资产栏宽度" />
        <ResizablePanel id="remote-sessions" minSize="45%">
          <div className="flex h-full min-w-0 flex-col">
            <div className="flex items-center gap-3 border-b p-2">
              <Tooltip>
                <TooltipTrigger
                  render={<Button size="icon-sm" variant="ghost" />}
                  aria-expanded={!collapsed}
                  aria-label={collapsed ? '展开资产' : '收起资产'}
                  onClick={() => (collapsed ? assetsPanel.current?.expand() : assetsPanel.current?.collapse())}
                >
                  {collapsed ? <PanelLeftOpenIcon /> : <PanelLeftCloseIcon />}
                </TooltipTrigger>
                <TooltipContent>{collapsed ? '展开资产' : '收起资产'}</TooltipContent>
              </Tooltip>
              {fullscreen && <FullscreenToggle />}
              <div role="tablist" aria-label="远程会话" className="flex min-w-0 items-center gap-1 overflow-x-auto">
                {tabs.map(tab => (
                  <div key={tab.sessionId} className="flex shrink-0 items-center">
                    <Button
                      size="sm"
                      role="tab"
                      aria-selected={active === tab.sessionId}
                      variant={active === tab.sessionId ? 'secondary' : 'ghost'}
                      onClick={() => showTab(tab.sessionId)}
                    >
                      {tab.device.name} · {tab.protocol.toUpperCase()}
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label={`关闭 ${tab.device.name} 连接`}
                      onClick={() => closeTab(tab)}
                    >
                      ×
                    </Button>
                  </div>
                ))}
              </div>
            </div>
            <div className="min-h-0 flex-1 overflow-auto p-4" hidden={!!active}>
              <Empty className="h-full">
                <EmptyHeader>
                  <EmptyMedia variant="icon">
                    <MonitorIcon />
                  </EmptyMedia>
                  <EmptyTitle>
                    {id && details.isSuccess && !device && !drawer ? '设备不存在或已无权访问' : '请选择设备'}
                  </EmptyTitle>
                </EmptyHeader>
              </Empty>
            </div>
            {tabs.map(tab => {
              const reconnect = () => {
                intent.current++
                connect({ intent: intent.current, ...tab.device, protocol: tab.protocol, replacing: tab.sessionId })
              }
              return (
                <SessionBoundary
                  key={tab.sessionId}
                  active={active === tab.sessionId}
                  retry={reconnect}
                  failed={() => {
                    phases.current.set(tab.sessionId, 'failed')
                    closeWorkspaceTab(tab, session)
                  }}
                >
                  {'kind' in tab ? (
                    <DatabasePane key={tab.sessionId} grant={tab} active={active === tab.sessionId} />
                  ) : (
                    <TerminalPane
                      key={tab.sessionId}
                      grant={tab}
                      footer={footer}
                      active={active === tab.sessionId}
                      disconnect={() => closeTab(tab)}
                      onState={phase => phases.current.set(tab.sessionId, phase)}
                      reconnect={reconnect}
                    />
                  )}
                </SessionBoundary>
              )
            })}
            <footer
              aria-label="工作区状态"
              className="flex shrink-0 items-center gap-1 border-t bg-muted px-2 py-1 text-xs"
            >
              <div ref={setFooter} className="flex min-w-0 flex-1 items-center gap-2 overflow-x-auto whitespace-nowrap">
                <span hidden={!!active}>{tabs.length ? '会话标签：' + tabs.length : '未建立连接'}</span>
              </div>
              <Button size="sm" variant="ghost" disabled={!id} onClick={() => setDrawer(true)}>
                资产详情
              </Button>
            </footer>
            <Sheet open={drawer} onOpenChange={changeDrawer}>
              <SheetContent side="right">
                <SheetHeader>
                  <SheetTitle>资产详情</SheetTitle>
                </SheetHeader>
                <div className="flex flex-col gap-3 overflow-auto px-4 pb-4">
                  {details.isError ? (
                    <Button onClick={() => void details.refetch()}>读取失败，重试</Button>
                  ) : details.isPending ? (
                    <LoadingState label="正在读取设备…" />
                  ) : device ? (
                    <section className="flex flex-col items-start gap-2">
                      <h2 className="font-semibold">{device.name}</h2>
                      <p className="text-sm text-muted-foreground">{device.groupName}</p>
                      {details.data?.canConnect && device.protocols.length ? (
                        <Button
                          className="mt-2"
                          disabled={details.isFetching || !!connecting}
                          onClick={() => {
                            intent.current++
                            if (details.data) openTarget(details.data, id)
                          }}
                        >
                          远程连接
                        </Button>
                      ) : (
                        <p>当前可查看设备，尚无可用的会话连接权限</p>
                      )}
                      {device.protocols
                        .filter(p => p.startsWith('db:') && tabs.some(t => t.device.id === id && t.protocol === p))
                        .map(protocol => (
                          <Button
                            key={protocol}
                            variant="outline"
                            disabled={details.isFetching || !details.data?.canConnect}
                            onClick={() => {
                              intent.current++
                              setDrawer(false)
                              connect({ intent: intent.current, id, name: device.name, protocol })
                            }}
                          >
                            新建独立会话 · {protocol.toUpperCase()}
                          </Button>
                        ))}
                    </section>
                  ) : (
                    '设备不存在或已无权访问'
                  )}
                </div>
              </SheetContent>
            </Sheet>
            {connecting && (
              <ConnectDialog
                key={connecting.intent}
                device={connecting}
                protocol={connecting.protocol}
                protocols={connecting.protocols}
                reuse={protocol => {
                  if (connecting.replacing || !connecting.protocols) return false
                  const tab = openTabs.current.find(
                    item => reusable(item) && item.device.id === connecting.id && item.protocol === protocol
                  )
                  if (!tab) return false
                  showTab(tab.sessionId)
                  return true
                }}
                done={addTab}
                cancel={() => {
                  intent.current++
                  connect(null)
                  changeDrawer(false)
                }}
              />
            )}
          </div>
        </ResizablePanel>
      </ResizablePanelGroup>
    </section>
  )
}
