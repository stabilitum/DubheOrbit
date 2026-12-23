import { type ReactNode, useId, useMemo, useRef, useState } from 'react'
import { Highlight, HighlightItem } from '@animate-ui/react/primitives/effects/highlight'
import { motionTokens, useTempoTransition } from '@animate-ui/react/utils/motion'
import { LayoutGroup, motion } from 'motion/react'
import { cn } from 'cn'
import {
  Building2,
  ChevronRight,
  ChevronsDownUp,
  ChevronsUpDown,
  Folder,
  Maximize2,
  Minimize2,
  RefreshCw,
  Search,
  X
} from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from '@/components/ui/input-group'
import { Tabs, TabsIndicator, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { QueryState } from '@/components/query-state'
import { useAvailableHeight } from '@/hooks/use-available-height'
import { useFullscreenTransition } from '@/hooks/use-fullscreen-transition'
import type { DeptResp } from '@/lib/api/dept'

export function DepartmentWorkbench({
  tree,
  children,
  refresh,
  fetching,
  actions
}: {
  tree: ReactNode
  children: ReactNode
  refresh: () => void
  fetching: boolean
  actions?: ReactNode
}) {
  const fullscreen = useFullscreenTransition()
  const area = useRef<HTMLDivElement>(null)
  useAvailableHeight(area, '--department-workbench-height')
  return (
    <>
      {fullscreen.isFullscreen && <div ref={fullscreen.spacerRef} style={{ height: fullscreen.reservedHeight }} />}
      <div
        ref={fullscreen.fullscreenRef}
        className={cn(
          'flex min-h-0 min-w-0 flex-1 flex-col gap-4',
          fullscreen.isFullscreen && 'h-screen bg-background p-4 md:p-6'
        )}
      >
        <header className="flex shrink-0 flex-wrap items-center justify-between gap-3">
          <h1 className="font-heading text-xl font-semibold tracking-tight">部门管理</h1>
          <div className="flex items-center gap-2">
            {actions}
            <Button
              type="button"
              variant="outline"
              size="icon-sm"
              aria-label="刷新部门树"
              disabled={fetching}
              onClick={refresh}
            >
              <RefreshCw className={cn(fetching && 'animate-spin')} />
            </Button>
            <Button
              type="button"
              variant="outline"
              size="icon-sm"
              aria-label={fullscreen.isFullscreen ? '退出全屏' : '全屏'}
              onClick={fullscreen.toggleFullscreen}
            >
              {fullscreen.isFullscreen ? <Minimize2 /> : <Maximize2 />}
            </Button>
          </div>
        </header>
        <div
          ref={area}
          className={cn(
            'grid min-h-0 min-w-0 flex-1 grid-cols-1 gap-4 lg:grid-cols-[296px_minmax(0,1fr)] xl:grid-cols-[320px_minmax(0,1fr)]',
            !fullscreen.isFullscreen &&
              'lg:h-(--department-workbench-height) lg:max-h-(--department-workbench-height) lg:flex-none'
          )}
        >
          {tree}
          {children}
        </div>
      </div>
    </>
  )
}

type TreeRow = { node: DeptResp; depth: number }
export function DepartmentTree({
  nodes,
  selected,
  select,
  loading,
  error,
  retry,
  extras,
  directory
}: {
  nodes: DeptResp[]
  selected: DeptResp['id'] | null
  select: (node: DeptResp) => void
  loading: boolean
  error: boolean
  retry: () => void
  extras?: (node: DeptResp) => ReactNode
  directory?: {
    isCompany: (node: DeptResp) => boolean
    load: (ids: string[]) => void
    setFiltering: (active: boolean) => void
    companyState: (node: DeptResp) => ReactNode
    footer: ReactNode
  }
}) {
  const [keyword, search] = useState('')
  const [status, filter] = useState('all')
  const [expanded, expand] = useState<Set<string>>(() => new Set())
  const [expandAll, setExpandAll] = useState(false)
  const layoutId = useId()
  const transition = useTempoTransition(motionTokens.spring.selection)
  const refs = useRef(new Map<string, HTMLDivElement>())
  const filtering = Boolean(keyword.trim()) || status !== 'all'
  const { rows, branches } = useMemo(() => {
    const branches: string[] = []
    const q = keyword.trim().toLowerCase()
    function visible(items: DeptResp[], depth: number): TreeRow[] {
      return items.flatMap(node => {
        const children = visible(node.children ?? [], depth + 1)
        const matches =
          (status === 'all' || String(node.status) === status) &&
          [node.name, node.code, node.description].some(value => value?.toLowerCase().includes(q))
        if (!matches && !children.length) return []
        const key = String(node.id)
        if (children.length || directory?.isCompany(node)) branches.push(key)
        return [{ node, depth }, ...(filtering || expandAll || expanded.has(key) ? children : [])]
      })
    }
    return { rows: visible(nodes, 0), branches }
  }, [nodes, status, keyword, expanded, expandAll, filtering, directory])
  const allExpanded = expandAll || (branches.length > 0 && branches.every(id => expanded.has(id)))
  function toggle(id: string) {
    if (!expandAll && !expanded.has(id)) directory?.load([id])
    expand(before => {
      const next = new Set(expandAll ? branches : before)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
    setExpandAll(false)
  }
  function selectRow(node: DeptResp) {
    if (directory?.isCompany(node) && !expandAll && !expanded.has(String(node.id))) toggle(String(node.id))
    select(node)
  }
  function changeKeyword(value: string) {
    search(value)
    directory?.setFiltering(Boolean(value.trim()) || status !== 'all')
  }
  function focus(node?: DeptResp) {
    if (!node) return
    refs.current.get(String(node.id))?.focus()
    select(node)
  }
  return (
    <Card className="flex min-h-0 min-w-0 flex-col gap-0 overflow-hidden py-0 lg:h-full">
      <div className="flex flex-col gap-2.5 border-b p-3">
        <InputGroup className="h-8">
          <InputGroupAddon>
            <Search className="size-3.5" />
          </InputGroupAddon>
          <InputGroupInput
            aria-label="搜索部门"
            placeholder={directory ? '搜索本页租户、部门名称或编码' : '搜索部门名称、编码或描述'}
            value={keyword}
            onChange={e => changeKeyword(e.target.value)}
          />
          {keyword && (
            <InputGroupAddon align="inline-end">
              <InputGroupButton aria-label="清除搜索" size="icon-xs" onClick={() => changeKeyword('')}>
                <X />
              </InputGroupButton>
            </InputGroupAddon>
          )}
        </InputGroup>
        <div className="flex items-center justify-between gap-2">
          <Tabs
            value={status}
            onValueChange={value => {
              filter(value)
              directory?.setFiltering(value !== 'all' || Boolean(keyword.trim()))
            }}
            className="min-w-0 flex-1 gap-0"
          >
            <TabsList className="relative grid h-7 w-full grid-cols-3 bg-muted group-data-horizontal/tabs:h-7">
              <TabsIndicator className="top-0.5 bottom-0.5 z-0 h-auto rounded-md border border-border/50 bg-background shadow-xs dark:border-input dark:bg-card" />
              {[
                ['all', '全部'],
                ['1', '启用'],
                ['2', '停用']
              ].map(([id, label]) => (
                <TabsTrigger
                  key={id}
                  value={id}
                  className="relative z-10 py-0.5 text-xs data-active:bg-transparent data-active:shadow-none"
                >
                  {label}
                </TabsTrigger>
              ))}
            </TabsList>
          </Tabs>
          <Button
            type="button"
            variant="outline"
            size="icon-sm"
            aria-label={allExpanded ? '收起全部部门' : '展开全部部门'}
            disabled={filtering || !branches.length}
            onClick={() => {
              if (!allExpanded) directory?.load(branches)
              setExpandAll(!allExpanded)
              expand(allExpanded ? new Set() : new Set(branches))
            }}
          >
            {allExpanded ? <ChevronsDownUp /> : <ChevronsUpDown />}
          </Button>
        </div>
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto p-2 max-lg:h-72">
        {loading ? (
          <p role="status" className="p-3">
            正在读取部门树…
          </p>
        ) : error ? (
          <QueryState state="error" onRetry={retry} />
        ) : !rows.length ? (
          <QueryState state="empty" title="暂无匹配部门" />
        ) : (
          <Highlight
            mode="parent"
            controlledItems
            click={false}
            forceUpdateBounds
            exitDelay={0}
            containerClassName="flex flex-col gap-0.5"
            className="rounded-lg bg-muted/75"
          >
            <LayoutGroup id={layoutId}>
              <div role="tree" aria-label="部门树" className="flex flex-col gap-0.5">
                {rows.map(({ node, depth }, index) => {
                  const id = String(node.id)
                  const active = node.id === selected
                  const branch = branches.includes(id)
                  const open = branch && (filtering || expandAll || expanded.has(id))
                  return (
                    <HighlightItem key={id} id={id}>
                      <div
                        role="treeitem"
                        aria-label={node.name}
                        aria-level={depth + 1}
                        aria-expanded={branch ? open : undefined}
                        aria-selected={active}
                        ref={el => {
                          if (el) refs.current.set(id, el)
                          else refs.current.delete(id)
                        }}
                        tabIndex={active || (index === 0 && !rows.some(row => row.node.id === selected)) ? 0 : -1}
                        style={{ paddingLeft: depth * 14 + 8 }}
                        onClick={() => selectRow(node)}
                        onKeyDown={e => {
                          if (e.target !== e.currentTarget) return
                          if (e.key === 'ArrowDown') focus(rows[index + 1]?.node)
                          else if (e.key === 'ArrowUp') focus(rows[index - 1]?.node)
                          else if (e.key === 'ArrowRight' && branch) {
                            if (open) focus(rows[index + 1]?.node)
                            else toggle(id)
                          } else if (e.key === 'ArrowLeft') {
                            if (open && !filtering) toggle(id)
                            else focus(rows.find(row => row.node.id === node.parentId)?.node)
                          } else if (e.key === 'Enter' || e.key === ' ') selectRow(node)
                          else return
                          e.preventDefault()
                        }}
                        className={cn(
                          'group/tree relative z-0 flex h-9 cursor-pointer items-center gap-1 rounded-lg pr-1.5 text-sm transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring',
                          active ? 'font-medium text-primary' : 'text-foreground/85 hover:text-foreground'
                        )}
                      >
                        {active && (
                          <motion.span
                            layoutId="department-selection"
                            aria-hidden
                            transition={transition}
                            className="pointer-events-none absolute inset-0 -z-10 rounded-lg bg-primary/10 ring-1 ring-primary/20 dark:bg-primary/15"
                          />
                        )}
                        {branch ? (
                          <button
                            type="button"
                            tabIndex={-1}
                            aria-label={(open ? '收起' : '展开') + node.name}
                            disabled={filtering}
                            onClick={e => {
                              e.stopPropagation()
                              toggle(id)
                            }}
                            className="flex size-5 shrink-0 items-center justify-center rounded-sm hover:bg-muted/80"
                          >
                            <ChevronRight
                              className={cn('size-3.5 transition-transform duration-150', open && 'rotate-90')}
                            />
                          </button>
                        ) : (
                          <span className="w-5 shrink-0" />
                        )}
                        {directory?.isCompany(node) ? (
                          <Building2 className="size-4 shrink-0" />
                        ) : (
                          <Folder className="size-4 shrink-0" />
                        )}
                        <span className="min-w-0 flex-1 truncate" title={node.name}>
                          {node.name}
                        </span>
                        {directory?.isCompany(node) && (
                          <span className="max-w-24 truncate text-xs text-muted-foreground" title={node.code}>
                            {node.code}
                          </span>
                        )}
                        {node.status === 2 && <Badge variant="outline">停用</Badge>}
                        {extras?.(node)}
                      </div>
                    </HighlightItem>
                  )
                })}
              </div>
            </LayoutGroup>
          </Highlight>
        )}
        {directory &&
          nodes
            .filter(node => expanded.has(String(node.id)) || filtering || expandAll)
            .map(node => <div key={node.id}>{directory.companyState(node)}</div>)}
      </div>
      {directory?.footer}
    </Card>
  )
}

export function DepartmentDetail({
  department,
  actions,
  children,
  message,
  company
}: {
  department?: DeptResp | null
  actions?: ReactNode
  children?: ReactNode
  message?: ReactNode
  company?: { name: string; code: string }
}) {
  const placeholder = department ? '无' : '请选择项目'
  const fields = [
    [company ? '租户ID' : '部门ID', company?.code ?? department?.id],
    ['创建人', department?.createUserString],
    ['超级管理员', department?.superAdmin],
    ['创建时间', department?.createTime]
  ]
  return (
    <section
      aria-label="当前部门"
      className="flex min-h-0 min-w-0 flex-col gap-4 lg:h-full lg:overflow-y-auto lg:p-0.5"
    >
      <Card className={cn('shrink-0 gap-0 overflow-hidden py-0', !department && 'text-muted-foreground')}>
        <div className="flex h-16 items-center justify-between gap-3 overflow-x-auto border-b px-5">
          <div className="flex min-w-0 items-center gap-2.5">
            <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border bg-muted/40">
              <Building2 className="size-4.5" />
            </span>
            <h2 className="truncate text-base font-semibold tracking-tight">
              {department?.name ?? company?.name ?? '请选择项目'}
            </h2>
            {department && (
              <>
                <Badge variant="secondary">{department.isSystem ? '系统内置' : '自定义'}</Badge>
                <Badge variant="outline" role="status" aria-label="部门状态">
                  {department.status === 1 ? '启用' : '停用'}
                </Badge>
              </>
            )}
          </div>
          {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
        </div>
        <dl className="grid h-32 grid-cols-2 content-center gap-x-6 gap-y-3 px-5 md:h-20 md:grid-cols-4">
          {fields.map(([label, value]) => (
            <div className="min-w-0" key={label}>
              <dt className="text-xs text-muted-foreground">{label}</dt>
              <dd title={String(value ?? placeholder)} className="truncate text-sm font-medium">
                {value ?? placeholder}
              </dd>
            </div>
          ))}
        </dl>
        <div className="flex h-24 flex-col gap-1 border-t bg-muted/20 px-5 py-3.5">
          <span className="text-xs text-muted-foreground">描述</span>
          <p className="min-h-0 overflow-y-auto text-sm break-all whitespace-pre-wrap">
            {department?.description || placeholder}
          </p>
        </div>
      </Card>
      <Card className="flex h-96 min-h-64 min-w-0 flex-col gap-0 overflow-hidden py-0 lg:h-auto lg:flex-1">
        <div className="flex h-14 shrink-0 items-center gap-2 border-b px-5">
          <h3 className="font-semibold">用户列表</h3>
          {department?.memberCount !== undefined && <Badge variant="secondary">{department.memberCount}</Badge>}
        </div>
        <div className="min-h-0 min-w-0 flex-1 overflow-auto px-4">
          {children ?? (
            <div className="grid h-full place-items-center text-sm text-muted-foreground">
              {message ?? '请选择项目'}
            </div>
          )}
        </div>
      </Card>
    </section>
  )
}
