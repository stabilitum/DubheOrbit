import { LoadingState } from '@/components/loading-state'
import { ChoiceField } from '@/components/choice-field'
import { Checkbox } from '@/components/ui/checkbox'
import { Textarea } from '@/components/ui/textarea'
import { useRef, useState, type FormEvent } from 'react'
import { useQuery } from '@tanstack/react-query'
import { EntityDrawer } from '@/components/entity-drawer'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import {
  getScript,
  listAudits,
  saveScript,
  testScript,
  type ScriptRow,
  type ScriptForm,
  type TestResult
} from '@/lib/api/scripts'
import { capabilities, events, draft, language, marker, templates } from './-model'

type Props = { id?: string; session: string; writable: boolean; close: () => void; saved: (script: ScriptRow) => void }
export function ScriptEditor(props: Props) {
  const { id, session, close } = props
  const detail = useQuery({
    queryKey: ['script-detail', session, id],
    enabled: !!id,
    queryFn: ({ signal }) => getScript(id!, signal)
  })
  const [busy, setBusy] = useState(false)
  const body =
    !id || detail.isSuccess ? (
      <Form {...props} row={id ? detail.data : undefined} busy={busy} setBusy={setBusy} />
    ) : detail.isError ? (
      <Button onClick={() => void detail.refetch()}>读取失败，重试</Button>
    ) : (
      <LoadingState label="正在读取脚本及事件绑定…" />
    )
  if (id)
    return (
      <EntityDrawer width={48} title="脚本属性" open onClose={close} closeDisabled={busy}>
        {body}
      </EntityDrawer>
    )
  return (
    <Dialog
      open
      onOpenChange={open => {
        if (!open && !busy) close()
      }}
    >
      <DialogContent className="max-h-[85dvh] overflow-auto sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>新增脚本</DialogTitle>
          <DialogDescription>配置源码、资源限额和事件绑定，保存前可以试运行。</DialogDescription>
        </DialogHeader>
        {body}
      </DialogContent>
    </Dialog>
  )
}
function Form({
  session,
  row,
  writable,
  busy,
  setBusy,
  saved
}: Props & { row?: ScriptRow; busy: boolean; setBusy: (v: boolean) => void }) {
  const [form, set] = useState(() => draft(row))
  const [lang, setLang] = useState<keyof typeof templates>(() => language(form.sourceText))
  const sources = useRef({ ...templates, [lang]: form.sourceText })
  const lock = useRef(false)
  const [handler, setHandler] = useState(row?.eventBindings[0]?.handlerFunction || 'main')
  const [event, setEvent] = useState('{}')
  const [result, show] = useState<TestResult | null>(null)
  const [error, fail] = useState('')
  const audits = useQuery({
    queryKey: ['script-history', session, row?.id],
    enabled: !!row,
    staleTime: 0,
    refetchOnMount: 'always',
    queryFn: ({ signal }) => listAudits(row!.id, signal)
  })
  function patch<K extends keyof ScriptForm>(k: K, v: ScriptForm[K]) {
    set(f => ({ ...f, [k]: v }))
    show(null)
  }
  async function run(e: FormEvent, mode: 'test' | 'save') {
    e.preventDefault()
    if (!writable || lock.current) return
    lock.current = true
    setBusy(true)
    fail('')
    show(null)
    try {
      const sourceText =
        lang === 'Ansible' && language(form.sourceText) !== 'Ansible'
          ? `${marker}\n${form.sourceText}`
          : form.sourceText
      if (lang === 'IDCL' && language(sourceText) === 'Ansible') throw new Error('源码标识与选择的语言不一致。')
      const data = {
        ...form,
        sourceText,
        capabilities: lang === 'Ansible' ? [] : form.capabilities,
        eventBindings: form.eventBindings.map(b => ({
          ...b,
          handlerFunction: lang === 'Ansible' ? 'main' : b.handlerFunction
        }))
      }
      if (mode === 'save') {
        saved(await saveScript(session, data))
      } else {
        let payload: unknown
        try {
          payload = JSON.parse(event)
        } catch {
          throw new Error('事件参数不是有效的 JSON。')
        }
        show(
          await testScript(session, {
            sourceText,
            capabilities: data.capabilities,
            handlerFunction: lang === 'Ansible' ? 'main' : handler,
            eventJson: payload
          })
        )
      }
    } catch (err) {
      fail(err instanceof Error ? err.message : '请求失败')
    } finally {
      lock.current = false
      setBusy(false)
    }
  }
  return (
    <div className="grid gap-4 overflow-auto p-4">
      <form onSubmit={e => void run(e, 'save')}>
        <fieldset disabled={busy || !writable} className="grid gap-4">
          <label>
            脚本名称
            <Input required maxLength={255} value={form.name} onChange={e => patch('name', e.target.value)} />
          </label>
          <label>
            语言{' '}
            <ChoiceField
              aria-label="语言"
              value={lang}
              onValueChange={value => {
                const next = value
                if (next !== 'IDCL' && next !== 'Ansible') return
                sources.current[lang] = form.sourceText
                patch('sourceText', sources.current[next])
                if (next === 'Ansible' && form.maxMemoryMb < 192) patch('maxMemoryMb', 384)
                setLang(next)
              }}
              options={[
                { value: 'IDCL', label: 'IDCL' },
                { value: 'Ansible', label: 'Ansible' }
              ]}
            />
          </label>
          <div>
            <label htmlFor="script-source-text">源码</label>
            <Textarea
              id="script-source-text"
              className="font-mono"
              rows={10}
              required
              value={form.sourceText}
              onChange={e => patch('sourceText', e.target.value)}
            />
          </div>
          <label>
            <Checkbox
              disabled={busy || !writable}
              checked={form.enabled}
              onCheckedChange={checked => patch('enabled', checked)}
            />{' '}
            启用脚本
          </label>
          {lang === 'IDCL' && (
            <fieldset className="flex flex-wrap gap-3">
              <legend>脚本能力</legend>
              {Object.entries(capabilities).map(([key, label]) => (
                <label key={key}>
                  <Checkbox
                    disabled={busy || !writable}
                    checked={form.capabilities.includes(key)}
                    onCheckedChange={checked =>
                      patch(
                        'capabilities',
                        checked ? [...form.capabilities, key] : form.capabilities.filter(v => v !== key)
                      )
                    }
                  />{' '}
                  {label}
                </label>
              ))}
            </fieldset>
          )}
          <div className="grid grid-cols-3 gap-2">
            {(
              [
                ['instructionBudgetPerRun', '指令预算', 1000, 10000000],
                ['timeoutSeconds', '超时（秒）', 1, 300],
                ['maxMemoryMb', '内存（MiB）', lang === 'Ansible' ? 192 : 8, 512]
              ] as const
            ).map(([key, label, min, max]) => (
              <label key={key}>
                {label}
                <Input
                  required
                  type="number"
                  min={min}
                  max={max}
                  value={form[key]}
                  onChange={e => patch(key, Number(e.target.value))}
                />
              </label>
            ))}
          </div>
          <fieldset className="grid gap-2">
            <legend>事件绑定</legend>
            {form.eventBindings.map((b, i) => {
              const update = (p: Partial<typeof b>) =>
                patch(
                  'eventBindings',
                  form.eventBindings.map((v, j) => (j === i ? { ...v, ...p } : v))
                )
              return (
                <div key={i} className="flex flex-wrap items-center gap-2">
                  <ChoiceField
                    aria-label="事件"
                    value={b.eventType}
                    onValueChange={value => update({ eventType: value })}
                    options={Object.entries(events).map(([k, v]) => ({ value: k, label: v }))}
                  />
                  <Input
                    aria-label="处理函数"
                    className="w-32"
                    required
                    value={lang === 'Ansible' ? 'main' : b.handlerFunction}
                    disabled={lang === 'Ansible'}
                    onChange={e => update({ handlerFunction: e.target.value })}
                  />
                  <label>
                    <Checkbox
                      disabled={busy || !writable}
                      checked={b.enabled}
                      onCheckedChange={checked => update({ enabled: checked })}
                    />{' '}
                    启用
                  </label>
                  {writable && (
                    <Button
                      type="button"
                      variant="link"
                      onClick={() =>
                        patch(
                          'eventBindings',
                          form.eventBindings.filter((_, j) => j !== i)
                        )
                      }
                    >
                      移除
                    </Button>
                  )}
                </div>
              )
            })}
            {writable && (
              <Button
                type="button"
                variant="outline"
                onClick={() =>
                  patch('eventBindings', [
                    ...form.eventBindings,
                    { eventType: 'snmp.alert.raised', handlerFunction: 'main', enabled: true }
                  ])
                }
              >
                添加绑定
              </Button>
            )}
          </fieldset>
          {writable && (
            <>
              <label>
                试运行处理函数
                <Input
                  value={lang === 'Ansible' ? 'main' : handler}
                  disabled={lang === 'Ansible'}
                  onChange={e => {
                    setHandler(e.target.value)
                    show(null)
                  }}
                />
              </label>
              <label>
                试运行事件（JSON）
                <Textarea
                  value={event}
                  onChange={e => {
                    setEvent(e.target.value)
                    show(null)
                  }}
                />
              </label>
              <div className="flex justify-end gap-2">
                <Button type="button" variant="outline" onClick={e => void run(e, 'test')}>
                  试运行
                </Button>
                <Button type="submit">保存</Button>
              </div>
            </>
          )}
        </fieldset>
      </form>
      {error && <p role="alert">{error}</p>}
      {result && (
        <div role="status">
          <p>
            {result.ok ? '试运行成功' : '试运行失败'} · 已用指令 {result.instructionsUsed}
          </p>
          <pre className="whitespace-pre-wrap">
            {[result.error, ...result.logs, ...result.notifies, ...result.dbWrites].filter(Boolean).join('\n')}
          </pre>
        </div>
      )}
      {row && (
        <section>
          <h3>执行审计</h3>
          {audits.isError ? (
            <Button onClick={() => void audits.refetch()}>读取审计失败，重试</Button>
          ) : audits.isPending ? (
            <LoadingState label="正在读取…" />
          ) : audits.data.length === 0 ? (
            <p>暂无执行记录</p>
          ) : (
            <ul>
              {audits.data.map(a => (
                <li key={a.id}>
                  {new Date(a.executedAt).toLocaleString()} · {a.eventType} · {a.action} · {a.status} {a.target}{' '}
                  {a.detail}
                </li>
              ))}
            </ul>
          )}
        </section>
      )}
    </div>
  )
}
