import { EntityDrawer } from '@/components/entity-drawer'
import { Dialog, DialogContent, DialogTitle } from '@/components/ui/dialog'
import { useState } from 'react'
import { z } from 'zod'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { Choice, type DbCall, type Run } from './-database-fields'

const names = z.array(z.string())
const docs = z.object({
  documents: names,
  cursor: z.string().optional(),
  hasMore: z.boolean().optional(),
  limitReached: z.boolean().optional()
})
const keys = z.object({
  keys: z.array(z.object({ name: z.string(), raw: z.string(), type: z.string(), ttl: z.number() })),
  cursor: z.string(),
  truncated: z.boolean()
})
type Props = { op: DbCall; run: Run; ops: readonly string[]; busy: boolean; error: string; active: boolean }
export function NativeDatabase(props: Props) {
  if (props.ops.includes('keys')) return <KeyBrowser {...props} />
  if (props.ops.includes('documents')) return <Documents {...props} />
  return <p>当前驱动不提供可用的浏览或查询操作。</p>
}
function Documents({ op, run, ops, busy, error, active }: Props) {
  const [databases, setDatabases] = useState<string[]>([])
  const [schema, setSchema] = useState('')
  const [collections, setCollections] = useState<string[]>([])
  const [table, setTable] = useState('')
  const [selector, setSelector] = useState('{}')
  const [page, setPage] = useState<z.infer<typeof docs>>()
  const [offset, setOffset] = useState(0)
  const [original, setOriginal] = useState<string | null>(null)
  const [adding, setAdding] = useState(false)
  const [draft, setDraft] = useState('{}')
  function reset() {
    setAdding(false)
    setPage(undefined)
    setOffset(0)
    setOriginal(null)
    setDraft('{}')
  }
  async function read(next: boolean) {
    const start = next ? offset + (page?.documents.length ?? 0) : 0
    const result = await op('documents', { schema, table, payload: selector, offset: start })
    setOriginal(null)
    setOffset(start)
    setPage(docs.parse(result))
  }
  return (
    <>
      <Button
        variant="outline"
        onClick={() =>
          run(async () => {
            const list = z
              .array(z.object({ name: z.string() }))
              .parse(await op('databases'))
              .map(d => d.name)
            setDatabases(list)
            setSchema('')
            setTable('')
            setCollections([])
            reset()
          })
        }
      >
        读取数据库
      </Button>
      <Choice
        label="数据库"
        options={databases}
        value={schema}
        change={s => {
          setSchema(s)
          setTable('')
          setCollections([])
          reset()
          if (s) run(async () => setCollections(names.parse(await op('collections', { schema: s }))))
        }}
      />
      <Choice
        label="集合"
        options={collections}
        value={table}
        change={t => {
          setTable(t)
          reset()
        }}
      />
      <label>
        文档筛选条件
        <Textarea
          value={selector}
          onChange={e => {
            setSelector(e.target.value)
            reset()
          }}
        />
      </label>
      <Button disabled={!schema || !table} onClick={() => run(() => read(false))}>
        查询文档
      </Button>
      {(page?.hasMore || page?.cursor) && (
        <Button variant="outline" onClick={() => run(() => read(true))}>
          下一页文档
        </Button>
      )}
      {page && (
        <p role="status">
          本页 {page.documents.length} 条{page.limitReached && '，已达到结果上限'}
        </p>
      )}
      {page?.documents.map((text, i) => (
        <div key={i}>
          <pre className="break-all whitespace-pre-wrap">{text || '文档超过预览上限'}</pre>
          {text && ops.includes('replace') && (
            <Button
              variant="outline"
              onClick={() => {
                setOriginal(text)
                setDraft(text)
              }}
            >
              编辑此文档
            </Button>
          )}
        </div>
      ))}
      {ops.includes('insert') && (
        <Button
          disabled={!table}
          onClick={() => {
            setDraft('{}')
            setAdding(true)
          }}
        >
          新增文档
        </Button>
      )}
      <Dialog
        open={active && adding}
        onOpenChange={open => {
          if (!busy) setAdding(open)
        }}
      >
        <DialogContent>
          <DialogTitle>新增文档</DialogTitle>
          <fieldset disabled={busy} className="grid gap-3">
            <label>
              新文档
              <Textarea value={draft} onChange={e => setDraft(e.target.value)} />
            </label>
            {error && <p role="alert">{error}</p>}
            <Button
              disabled={!draft.trim()}
              onClick={() =>
                run(async () => {
                  await op('insert', { schema, table, payload: draft })
                  setAdding(false)
                  setDraft('{}')
                  setPage(undefined)
                  await read(false)
                })
              }
            >
              插入文档
            </Button>
          </fieldset>
        </DialogContent>
      </Dialog>
      <EntityDrawer
        open={active && original !== null}
        onClose={() => setOriginal(null)}
        closeDisabled={busy}
        title="编辑文档"
        description={`${schema}.${table}`}
      >
        <fieldset disabled={busy} className="grid gap-3 p-4">
          <label>
            文档内容
            <Textarea value={draft} onChange={e => setDraft(e.target.value)} />
          </label>
          {error && <p role="alert">{error}</p>}
          <Button
            disabled={!draft.trim() || draft === original}
            onClick={() =>
              run(async () => {
                if (!original) return
                if (
                  !z
                    .object({ matched: z.number() })
                    .parse(
                      await op('replace', { schema, table, payload: JSON.stringify({ original, replacement: draft }) })
                    ).matched
                )
                  throw new Error('文档已变更，请重新读取后编辑。')
                setOriginal(null)
                setPage(undefined)
                await read(false)
              })
            }
          >
            保存修改
          </Button>
        </fieldset>
      </EntityDrawer>
    </>
  )
}
function KeyBrowser({ op, run, ops, busy, error, active }: Props) {
  const [pattern, setPattern] = useState('*')
  const [page, setPage] = useState<z.infer<typeof keys>>()
  const [key, setKey] = useState('')
  const [adding, setAdding] = useState(false)
  const [value, setValue] = useState('')
  const [detail, setDetail] = useState('')
  const [newKey, setNewKey] = useState('')
  const [command, setCommand] = useState('TYPE')
  const [start, setStart] = useState('0')
  const [length, setLength] = useState('512')
  async function scan(cursor = '') {
    setPage(keys.parse(await op('keys', { cursor, payload: pattern })))
    setDetail('')
  }
  return (
    <>
      <label>
        键匹配模式
        <Input
          value={pattern}
          onChange={e => {
            setPattern(e.target.value)
            setPage(undefined)
            setDetail('')
          }}
        />
      </label>
      <Button onClick={() => run(() => scan())}>扫描键</Button>
      {page?.cursor && (
        <Button variant="outline" onClick={() => run(() => scan(page.cursor))}>
          下一页键
        </Button>
      )}
      {page && (
        <p>
          本页 {page.keys.length} 个键{page.truncated && '，请缩小匹配范围'}
        </p>
      )}
      <ul>
        {page?.keys.map(k => (
          <li key={k.raw}>
            {k.name} · {k.type} · {k.ttl < 0 ? (k.ttl === -1 ? '永不过期' : '已失效') : `TTL ${k.ttl} 秒`}{' '}
            {k.type === 'string' && (
              <Button
                variant="link"
                onClick={() =>
                  run(async () => {
                    const r = z
                      .object({ text: z.string(), truncated: z.boolean() })
                      .parse(await op('value', { payload: k.raw }))
                    setDetail(r.text + (r.truncated ? '…' : ''))
                  })
                }
              >
                预览值
              </Button>
            )}
          </li>
        ))}
      </ul>
      <label>
        键名
        <Input value={key} onChange={e => setKey(e.target.value)} />
      </label>
      <Choice
        label="单键命令"
        options={['TYPE', 'TTL', 'PTTL', 'EXISTS', 'STRLEN', 'HLEN', 'LLEN', 'SCARD', 'ZCARD', 'GETRANGE']}
        value={command}
        change={setCommand}
      />
      {command === 'GETRANGE' && (
        <>
          <label>
            起始字节
            <Input type="number" min="0" value={start} onChange={e => setStart(e.target.value)} />
          </label>
          <label>
            字节数
            <Input type="number" min="1" max="8192" value={length} onChange={e => setLength(e.target.value)} />
          </label>
        </>
      )}
      <Button
        disabled={!key || !command}
        onClick={() =>
          run(async () =>
            setDetail(
              JSON.stringify(
                await op('keycommand', {
                  payload: JSON.stringify({
                    command,
                    key,
                    ...(command === 'GETRANGE' ? { start: Number(start), length: Number(length) } : {})
                  })
                })
              )
            )
          )
        }
      >
        执行命令
      </Button>
      <pre className="break-all whitespace-pre-wrap">{detail}</pre>
      {ops.includes('createkey') && (
        <Button
          onClick={() => {
            setNewKey('')
            setValue('')
            setAdding(true)
          }}
        >
          新建字符串键
        </Button>
      )}
      <Dialog
        open={active && adding}
        onOpenChange={open => {
          if (!busy) setAdding(open)
        }}
      >
        <DialogContent>
          <DialogTitle>新建字符串键</DialogTitle>
          <fieldset disabled={busy} className="grid gap-3">
            <label>
              键名
              <Input value={newKey} onChange={e => setNewKey(e.target.value)} />
            </label>
            <label>
              键值
              <Textarea value={value} onChange={e => setValue(e.target.value)} />
            </label>
            {error && <p role="alert">{error}</p>}
            <Button
              disabled={!newKey}
              onClick={() =>
                run(async () => {
                  await op('createkey', { payload: JSON.stringify({ name: newKey, value }) })
                  setAdding(false)
                  setValue('')
                  await scan()
                })
              }
            >
              创建键
            </Button>
          </fieldset>
        </DialogContent>
      </Dialog>
    </>
  )
}
