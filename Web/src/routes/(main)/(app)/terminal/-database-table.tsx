import { editableCell, type GridCell } from '@/lib/terminal-database'
import { useState } from 'react'
import { z } from 'zod'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { Dialog, DialogContent, DialogTitle } from '@/components/ui/dialog'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { EntityDrawer } from '@/components/entity-drawer'
import { Choice, type DbCall, type Run } from './-database-fields'

const names = z.array(z.string())
const gridResult = z.object({
  columns: names,
  keys: names,
  writable: names,
  rows: z.array(z.array(z.string().nullable())),
  more: z.boolean()
})
type Grid = z.infer<typeof gridResult>
export function TableEditor({
  op,
  run,
  ops,
  schema,
  table,
  mysql,
  transaction,
  busy,
  active
}: {
  op: DbCall
  run: Run
  ops: readonly string[]
  schema: string
  table: string
  mysql: boolean
  transaction: boolean
  busy: boolean
  active: boolean
}) {
  const [grid, setGrid] = useState<Grid>()
  const [offset, setOffset] = useState(0)
  const [cell, setCell] = useState<GridCell | null>(null)
  const [value, setValue] = useState('')
  const [isNull, setNull] = useState(false)
  const [adding, setAdding] = useState(false)
  const [column, setColumn] = useState('')
  const [type, setType] = useState('text')
  const [preview, setPreview] = useState('')
  function call(action: string, data: object, start = 0) {
    return op(action, { schema, table, payload: JSON.stringify(data), offset: start })
  }
  async function load(start: number) {
    const next = gridResult.parse(await call('grid', {}, start))
    setGrid(next)
    setOffset(start)
  }
  return (
    <section className="space-y-2" aria-label="表数据与结构">
      <Button variant="outline" onClick={() => run(() => load(0))}>
        浏览表数据
      </Button>
      {grid && (
        <>
          <Table>
            <TableHeader>
              <TableRow>
                {grid.columns.map(c => (
                  <TableHead key={c}>{c}</TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>
              {grid.rows.map((row, i) => (
                <TableRow key={i}>
                  {grid.columns.map((col, j) => {
                    const c = ops.includes('update') ? editableCell(grid, row, col) : null
                    return (
                      <TableCell key={col}>
                        {c ? (
                          <Button
                            variant="link"
                            aria-label={`编辑 ${col}，第 ${offset + i + 1} 行`}
                            onClick={() => {
                              setCell(c)
                              setValue(c.original ?? '')
                              setNull(c.original === null)
                            }}
                          >
                            {row[j] ?? 'NULL'}
                          </Button>
                        ) : (
                          (row[j] ?? 'NULL')
                        )}
                      </TableCell>
                    )
                  })}
                </TableRow>
              ))}
            </TableBody>
          </Table>
          {grid.more && grid.rows.length > 0 && (
            <Button variant="outline" onClick={() => run(() => load(offset + grid.rows.length))}>
              下一页记录
            </Button>
          )}
        </>
      )}
      <EntityDrawer
        open={active && !!cell}
        onClose={() => setCell(null)}
        title="编辑字段"
        badge={cell?.column}
        closeDisabled={busy}
        canClose={() => !busy}
      >
        <div className="space-y-3 p-4">
          <label>
            字段值
            <Textarea
              value={value}
              maxLength={8000}
              disabled={busy || isNull}
              onChange={e => setValue(e.target.value)}
            />
          </label>
          <label>
            <input type="checkbox" checked={isNull} disabled={busy} onChange={e => setNull(e.target.checked)} /> 设为
            NULL
          </label>
          <Button
            disabled={busy || !cell}
            onClick={() =>
              run(async () => {
                if (!cell) return
                await call('update', { ...cell, value: isNull ? null : value })
                setCell(null)
                setGrid(undefined)
                await load(offset)
              })
            }
          >
            保存字段
          </Button>
        </div>
      </EntityDrawer>
      {ops.includes('design') && ops.includes('apply') && (
        <>
          <Button
            variant="outline"
            onClick={() => {
              setColumn('')
              setType('text')
              setPreview('')
              setAdding(true)
            }}
          >
            新增列
          </Button>
          <Dialog
            open={active && adding}
            onOpenChange={v => {
              if (!busy) setAdding(v)
            }}
          >
            <DialogContent>
              <DialogTitle>
                新增列 · {schema}.{table}
              </DialogTitle>
              <fieldset disabled={busy} className="space-y-3">
                <label>
                  列名
                  <Input
                    value={column}
                    maxLength={63}
                    onChange={e => {
                      setColumn(e.target.value)
                      setPreview('')
                    }}
                  />
                </label>
                <Choice
                  label="数据类型"
                  value={type}
                  options={['text', 'integer', 'bigint', 'boolean', 'date', mysql ? 'varchar(255)' : 'uuid']}
                  change={t => {
                    setType(t)
                    setPreview('')
                  }}
                />
                <Button
                  disabled={!column.trim() || !type}
                  onClick={() =>
                    run(async () =>
                      setPreview(
                        z.object({ sql: z.string().min(1) }).parse(await call('design', { column, type, preview: '' }))
                          .sql
                      )
                    )
                  }
                >
                  预览 SQL
                </Button>
                {preview && (
                  <>
                    <pre className="whitespace-pre-wrap">{preview}</pre>
                    <Button
                      disabled={mysql && transaction}
                      onClick={() =>
                        run(async () => {
                          await call('apply', { column, type, preview })
                          setAdding(false)
                          setPreview('')
                          setGrid(undefined)
                          await load(0)
                        })
                      }
                    >
                      {mysql && transaction ? '请先提交或回滚事务' : '执行以上 SQL'}
                    </Button>
                  </>
                )}
              </fieldset>
            </DialogContent>
          </Dialog>
        </>
      )}
    </section>
  )
}
