import { useRef, useState } from 'react'
import { createFileRoute } from '@tanstack/react-router'
import {
  ArrowUpIcon,
  BotIcon,
  ChevronRightIcon,
  FileTextIcon,
  MessageSquareIcon,
  PanelLeftIcon,
  ServerIcon,
  SparklesIcon,
  SquarePenIcon,
  WorkflowIcon
} from 'lucide-react'

import { Button } from '@/components/ui/button'
import { Textarea } from '@/components/ui/textarea'
import { getSessionId } from '@/lib/auth-session'

export const Route = createFileRoute('/(main)/(app)/dashboard/agent')({ component: AgentPage })

const examples = [
  { icon: ServerIcon, title: '设备巡检', prompt: '帮我整理一份网络设备日常巡检清单。' },
  { icon: WorkflowIcon, title: '分析告警', prompt: '如何按影响范围和紧急程度梳理告警？' },
  { icon: FileTextIcon, title: '编写交接记录', prompt: '帮我起草一份运维值班交接记录模板。' }
]

function AgentPage() {
  return <AgentWorkspace key={getSessionId()} />
}

function AgentWorkspace() {
  const [drafts, setDrafts] = useState([''])
  const [active, select] = useState(0)
  const [expanded, toggle] = useState(true)
  const editor = useRef<HTMLTextAreaElement>(null)
  function edit(text: string) {
    setDrafts(items => items.map((item, index) => (index === active ? text : item)))
  }
  function start() {
    const empty = drafts.indexOf('')
    if (empty === -1) setDrafts([...drafts, ''])
    select(empty === -1 ? drafts.length : empty)
    editor.current?.focus()
  }
  return (
    <section
      aria-label="Agent 对话"
      className="flex h-full min-h-96 flex-col overflow-hidden rounded-xl border bg-background md:flex-row"
    >
      {expanded && (
        <aside
          aria-label="对话草稿"
          className="flex max-h-40 shrink-0 flex-col gap-2 border-b bg-muted/40 p-3 md:max-h-none md:w-56 md:border-r md:border-b-0"
        >
          <Button variant="outline" className="justify-start" onClick={start}>
            <SquarePenIcon />
            新对话
          </Button>
          <p className="px-2 pt-2 text-xs text-muted-foreground">本页草稿</p>
          <div className="min-h-0 overflow-auto">
            {drafts.map((text, index) => (
              <Button
                key={index}
                size="sm"
                variant={index === active ? 'secondary' : 'ghost'}
                aria-pressed={index === active}
                className="w-full justify-start"
                onClick={() => select(index)}
              >
                <MessageSquareIcon />
                <span className="truncate">{text.trim() || '空白草稿'}</span>
              </Button>
            ))}
          </div>
        </aside>
      )}
      <div className="flex min-w-0 flex-1 flex-col overflow-auto">
        <header className="flex items-center gap-2 p-3">
          <Button
            variant="ghost"
            size="icon-sm"
            aria-label="切换草稿栏"
            aria-expanded={expanded}
            onClick={() => toggle(!expanded)}
          >
            <PanelLeftIcon />
          </Button>
          <span className="font-semibold">Agent</span>
          <span className="ml-auto flex items-center gap-1.5 text-xs text-muted-foreground">
            <BotIcon className="size-4" />
            模型未接入
          </span>
        </header>
        <div className="mx-auto my-auto flex w-full max-w-3xl flex-col gap-6 px-5 py-8">
          <div className="flex flex-col items-center gap-3">
            <div className="rounded-2xl bg-primary/10 p-3 text-primary">
              <SparklesIcon className="size-7" />
            </div>
            <h1 className="text-center text-2xl font-semibold tracking-tight">今天想处理什么？</h1>
          </div>
          <div className="rounded-3xl border p-3 shadow-sm focus-within:border-ring">
            <Textarea
              ref={editor}
              aria-label="对话内容"
              placeholder="输入你的问题…"
              maxLength={4000}
              value={drafts[active]}
              onChange={event => edit(event.target.value)}
              className="max-h-52 resize-none border-0 shadow-none focus-visible:ring-0 dark:bg-transparent"
            />
            <div className="flex items-center justify-between gap-3 pl-2">
              <span className="text-xs text-muted-foreground">仅在本页暂存，刷新后清空</span>
              <Button aria-label="发送消息" size="icon" className="rounded-full" disabled>
                <ArrowUpIcon />
              </Button>
            </div>
          </div>
          <div className="flex flex-wrap justify-center gap-2">
            {examples.map(({ icon: Icon, title, prompt }) => (
              <Button
                key={title}
                variant="outline"
                size="sm"
                className="rounded-full"
                disabled={!!drafts[active]}
                onClick={() => {
                  edit(prompt)
                  editor.current?.focus()
                }}
              >
                <Icon />
                {title}
                <ChevronRightIcon className="text-muted-foreground" />
              </Button>
            ))}
          </div>
        </div>
      </div>
    </section>
  )
}
