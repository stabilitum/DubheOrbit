import { useEffect, useRef, useState } from 'react'
import { z } from 'zod'

import { Button } from '@/components/ui/button'
import { Choice, type DbCall, type Run } from './-database-fields'
import { Textarea } from '@/components/ui/textarea'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ApiError, http } from '@/lib/http'
import { getSessionId, getSessionSignal } from '@/lib/auth-session'
import { tablePreviewSql, watchDatabaseTab } from '@/lib/terminal-database'
import type { DatabaseGrant } from '@/lib/terminal-protocol'
import { databaseProfile } from '@/lib/api/device-wizard'
import { TableEditor } from './-database-table'
import { NativeDatabase } from './-native-database'
import { closeWorkspaceTab } from './-session'

const names = z.array(z.string())
const objects = z.array(z.object({ name: z.string() }))
const pageSchema = z.object({
  columns: names,
  rows: z.array(z.array(z.unknown())),
  affected_rows: z.number().optional(),
  has_more: z.boolean().optional(),
  truncated: z.boolean().optional(),
  session_id: z.string().nullable().optional()
})
export function DatabasePane({ grant, active }: { grant: DatabaseGrant; active: boolean }) {
  const profile = databaseProfile(grant.protocol)
  const ops: readonly string[] = profile?.operations ?? []
  const [busy, setBusy] = useState(false)
  const lock = useRef(false)
  const [error, setError] = useState('')
  const [ended, setEnded] = useState(false)
  const lifetime = useRef<ReturnType<typeof watchDatabaseTab> | null>(null)
  useEffect(() => {
    const login = getSessionId()
    const tab = watchDatabaseTab(
      getSessionSignal(),
      signal => http.get(`/remote/database-tabs/${grant.sessionId}`, { silent: true, skipAuthRefresh: true, signal }),
      () => closeWorkspaceTab(grant, login),
      () => setEnded(true)
    )
    lifetime.current = tab
    return tab.dispose
  }, [grant])
  const op: DbCall = async (action, args = {}) => {
    const owner = lifetime.current
    if (!owner || owner.signal.aborted || ended || !ops.includes(action)) throw new Error('此操作不可用')
    try {
      return await http.post<unknown>(
        `/remote/database-tabs/${grant.sessionId}`,
        { action, ...args },
        { silent: true, skipAuthRefresh: true, signal: owner.signal }
      )
    } catch (cause) {
      if (
        !owner.signal.aborted &&
        cause instanceof ApiError &&
        [0, 401, 403, 404, 502, 503, 504].includes(cause.status ?? 0)
      ) {
        owner.stop()
      }
      throw cause
    }
  }
  const run: Run = async job => {
    if (lock.current || ended) return
    lock.current = true
    setBusy(true)
    setError('')
    try {
      await job()
    } catch (err) {
      if (!lifetime.current?.signal.aborted) setError(err instanceof Error ? err.message : '数据库操作失败')
    } finally {
      lock.current = false
      if (!lifetime.current?.signal.aborted) setBusy(false)
    }
  }
  return (
    <section
      hidden={!active}
      aria-label={`${profile?.label ?? grant.protocol} 工作台`}
      className="min-h-0 flex-1 space-y-3 overflow-auto p-4"
    >
      {ended ? (
        <p role="alert">连接已结束或权限已变更，请关闭标签后重新连接。</p>
      ) : (
        <>
          {error && <p role="alert">{error}</p>}
          {busy && ops.includes('cancel') && (
            <Button
              variant="outline"
              onClick={() => void op('cancel').catch(() => setError('取消未获确认，请等待执行结果。'))}
            >
              取消当前操作
            </Button>
          )}
          <fieldset disabled={busy} aria-busy={busy} className="space-y-3">
            {profile && ops.includes('query') ? (
              <SqlWorkspace
                op={op}
                run={run}
                ops={ops}
                dbType={profile.dbType}
                executor={profile.executor ?? ''}
                busy={busy}
                active={active}
              />
            ) : (
              <NativeDatabase {...{ op, run, ops, busy, error, active }} />
            )}
          </fieldset>
        </>
      )}
    </section>
  )
}
function SqlWorkspace({
  op,
  run,
  ops,
  dbType,
  executor,
  busy,
  active
}: {
  op: DbCall
  run: Run
  ops: readonly string[]
  dbType: string
  executor: string
  busy: boolean
  active: boolean
}) {
  const [schemas, setSchemas] = useState<string[]>([])
  const [schema, setSchema] = useState('')
  const [tables, setTables] = useState<string[]>([])
  const [table, setTable] = useState('')
  const [moreTables, setMoreTables] = useState(false)
  const [columns, setColumns] = useState<string[]>([])
  const editor = useRef<HTMLTextAreaElement>(null)
  const [selected, setSelected] = useState(false)
  const [executable, setExecutable] = useState(false)
  const [page, setPage] = useState<z.infer<typeof pageSchema>>()
  const [transaction, setTransaction] = useState(false)
  const cursor = page?.has_more ? page.session_id : null
  function queryText(input: HTMLTextAreaElement) {
    return input.selectionStart === input.selectionEnd
      ? input.value.trim()
      : input.value.slice(input.selectionStart, input.selectionEnd).trim()
  }
  function syncEditor(input: HTMLTextAreaElement) {
    setSelected(input.selectionStart !== input.selectionEnd)
    setExecutable(Boolean(queryText(input)))
  }
  function execute() {
    const sql = editor.current && queryText(editor.current)
    if (!sql || busy) return
    void run(async () => {
      await release()
      setPage(pageSchema.parse(await op('query', { sql })))
    })
  }
  function insertPreview() {
    const input = editor.current
    if (!input || !table) return
    const preview = tablePreviewSql(dbType, executor, schema, table)
    input.setRangeText(preview, input.selectionStart, input.selectionEnd, 'select')
    input.focus()
    syncEditor(input)
  }
  async function release() {
    if (page?.has_more && page.session_id) await op('release', { cursor: page.session_id })
    setPage(undefined)
  }
  async function listTables(selected: string, previous: string[]) {
    const batch = objects.parse(await op('tables', { schema: selected, offset: previous.length })).map(row => row.name)
    setTables([...previous, ...batch])
    setMoreTables(batch.length > 0)
  }
  return (
    <>
      <div className="flex flex-wrap items-end gap-2">
        {ops.includes('schemas') && (
          <Button
            variant="outline"
            onClick={() =>
              run(async () => {
                setSchemas(names.parse(await op('schemas')))
                setSchema('')
                setTable('')
                setTables([])
                setMoreTables(false)
                setColumns([])
              })
            }
          >
            读取对象目录
          </Button>
        )}
        {ops.includes('tables') && (
          <Choice
            label="模式"
            value={schema}
            options={schemas}
            change={s => {
              setSchema(s)
              setTable('')
              setTables([])
              setColumns([])
              setMoreTables(false)
              if (s) run(() => listTables(s, []))
            }}
          />
        )}
        {ops.includes('tables') && (
          <Choice
            label="表或视图"
            value={table}
            options={tables}
            change={t => {
              setTable(t)
              setColumns([])
              if (t && ops.includes('columns'))
                run(async () => setColumns(objects.parse(await op('columns', { schema, table: t })).map(c => c.name)))
            }}
          />
        )}
        {moreTables && (
          <Button variant="outline" onClick={() => run(() => listTables(schema, tables))}>
            加载更多对象
          </Button>
        )}
      </div>
      {table && <p>字段：{columns.join('、') || '无可见字段'}</p>}
      {schema && table && ops.includes('grid') && (
        <fieldset disabled={!!cursor}>
          <TableEditor
            key={JSON.stringify([schema, table])}
            mysql={executor === 'mariadb'}
            {...{ op, run, ops, schema, table, transaction, busy, active }}
          />
        </fieldset>
      )}
      <label>
        查询语句
        <Textarea
          ref={editor}
          className="min-h-24 font-mono"
          maxLength={49152}
          spellCheck={false}
          placeholder="输入 SQL，可选中一段单独执行"
          onChange={e => syncEditor(e.currentTarget)}
          onSelect={e => syncEditor(e.currentTarget)}
          onKeyDown={e => {
            if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && !e.nativeEvent.isComposing) {
              e.preventDefault()
              if (!e.repeat) execute()
            }
          }}
        />
      </label>
      <div className="flex flex-wrap gap-2">
        <Button variant="outline" disabled={!table} onClick={insertPreview}>
          插入前 100 行查询
        </Button>
        <Button disabled={!executable} onClick={execute}>
          {selected ? '执行选区' : '执行全部 SQL'}
        </Button>
        {transaction ? (
          <>
            <Button
              variant="outline"
              onClick={() =>
                run(async () => {
                  await release()
                  await op('commit')
                  setTransaction(false)
                })
              }
            >
              提交事务
            </Button>
            <Button
              variant="outline"
              onClick={() =>
                run(async () => {
                  await release()
                  await op('rollback')
                  setTransaction(false)
                })
              }
            >
              回滚事务
            </Button>
          </>
        ) : (
          ops.includes('begin') && (
            <Button
              variant="outline"
              onClick={() =>
                run(async () => {
                  await release()
                  await op('begin')
                  setTransaction(true)
                })
              }
            >
              开始事务
            </Button>
          )
        )}
        {ops.includes('next') && cursor && (
          <Button
            variant="outline"
            onClick={() => run(async () => setPage(pageSchema.parse(await op('next', { cursor }))))}
          >
            下一页结果
          </Button>
        )}
      </div>
      {page && (
        <>
          <p role="status">
            本页 {page.rows.length} 行{page.affected_rows != null ? `，影响 ${page.affected_rows} 行` : ''}
            {page.truncated && '，已达到结果上限'}
          </p>
          <Table>
            <TableHeader>
              <TableRow>
                {page.columns.map((name, i) => (
                  <TableHead key={i}>{name}</TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>
              {page.rows.map((row, i) => (
                <TableRow key={i}>
                  {row.map((v, j) => (
                    <TableCell key={j}>{v === null ? 'NULL' : typeof v === 'string' ? v : JSON.stringify(v)}</TableCell>
                  ))}
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </>
      )}
    </>
  )
}
