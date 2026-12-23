import { ChoiceField } from '@/components/choice-field'
import { useMemo, useRef, useState, type FormEvent } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTable, type ColumnDef, type PaginationState } from '@tanstack/react-table'
import { DataTable } from '@/components/data-table'
import { EntityDrawer } from '@/components/entity-drawer'
import { DetailGrid, DetailField } from '@/components/detail-field'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { dataTableFeatures, type DataTableFeatures } from '@/lib/data-table-features'
import { getSessionId, getSessionSignal } from '@/lib/auth-session'
import { silentOperationToken } from '@/lib/api/silent-operation'
import { OpTokenScopes } from '@/security/op-token-scopes'
import { http } from '@/lib/http'

const path = '/snmp/oid-libraries'
type Entry = {
  key: string
  oid: string
  units?: string
  kind?: string
  module?: string
  access?: string
  status?: string
  enums?: unknown[]
  pollPlan?: { oid: string; mode: string } | null
}
type Metadata = {
  entries: Entry[]
  oids: Record<string, string>
  warnings: { code: string; message: string; line?: number }[]
}
type Preview = Metadata & { format: string; stats: { accepted: number; skipped: number; parsed: number } }
type Library = Metadata & {
  id: string
  name: string
  description: string
  source: string
  oidCount: number
  updatedAt: number
  sourceFormat: string
}

const entryColumns: ColumnDef<DataTableFeatures, Entry>[] = [
  { accessorKey: 'key', header: '名称' },
  { accessorKey: 'oid', header: 'OID' },
  { accessorKey: 'kind', header: '类型' },
  { accessorKey: 'module', header: '模块' },
  { accessorKey: 'access', header: '访问' },
  { accessorKey: 'status', header: '状态' },
  { id: 'poll', header: '轮询', accessorFn: e => e.pollPlan?.mode || '—' },
  { id: 'enums', header: '枚举', accessorFn: e => e.enums?.length ?? 0 },
  { accessorKey: 'units', header: '单位' }
]
function EntryTable({ entries }: { entries: Entry[] }) {
  const [pagination, onPaginationChange] = useState<PaginationState>({ pageIndex: 0, pageSize: 10 })
  const table = useTable({
    features: dataTableFeatures,
    columns: entryColumns,
    data: entries,
    state: { pagination },
    onPaginationChange
  })
  return (
    <DataTable
      table={table}
      isLoading={false}
      isError={false}
      isShowingPreviousRows={false}
      showPagination={entries.length > 10}
    />
  )
}

export function OidLibraries({ session }: { session: string }) {
  const list = useQuery({
    queryKey: [path, session],
    queryFn: ({ signal }) => http.get<Library[]>(path, { signal }),
    gcTime: 0
  })
  const [importing, openImport] = useState(false)
  const [selected, select] = useState<string | null>(null)
  const [pagination, paginate] = useState<PaginationState>({ pageIndex: 0, pageSize: 10 })
  const columns = useMemo<ColumnDef<DataTableFeatures, Library>[]>(
    () => [
      { accessorKey: 'name', header: '名称' },
      { accessorKey: 'description', header: '说明' },
      { accessorKey: 'source', header: '来源' },
      { accessorKey: 'oidCount', header: 'OID 数量' },
      { id: 'updated', header: '更新时间', accessorFn: r => new Date(r.updatedAt).toLocaleString() },
      {
        id: 'actions',
        header: '操作',
        cell: ({ row }) => (
          <Button variant="ghost" onClick={() => select(row.original.id)}>
            属性
          </Button>
        )
      }
    ],
    []
  )
  const table = useTable({
    features: dataTableFeatures,
    columns,
    data: list.isError ? [] : (list.data ?? []),
    getRowId: r => r.id,
    state: { pagination },
    onPaginationChange: paginate
  })
  const row = !list.isError && list.data?.find(r => r.id === selected)
  return (
    <section aria-label="OID 库" className="grid gap-4 border-t pt-4">
      <div className="flex justify-between">
        <h3>平台 OID 库</h3>
        <Button onClick={() => openImport(true)}>导入 OID 库</Button>
      </div>
      <DataTable
        table={table}
        isLoading={list.isPending}
        isError={list.isError}
        isShowingPreviousRows={false}
        onRetry={() => void list.refetch()}
      />
      {row && (
        <EntityDrawer open width={48} title="OID 库属性" onClose={() => select(null)}>
          <div className="space-y-4 overflow-auto p-4">
            <DetailGrid>
              <DetailField label="名称">{row.name}</DetailField>
              <DetailField label="来源">{row.source}</DetailField>
              <DetailField label="格式">{row.sourceFormat}</DetailField>
              <DetailField label="说明">{row.description || '—'}</DetailField>
            </DetailGrid>
            <EntryTable
              entries={row.entries.length ? row.entries : Object.entries(row.oids).map(([key, oid]) => ({ key, oid }))}
            />
          </div>
        </EntityDrawer>
      )}
      {importing && (
        <ImportLibrary
          session={session}
          close={() => openImport(false)}
          saved={() => {
            openImport(false)
            void list.refetch()
          }}
        />
      )}
    </section>
  )
}

function ImportLibrary({ session, close, saved }: { session: string; close: () => void; saved: () => void }) {
  const [preview, show] = useState<Preview | null>(null)
  const [busy, setBusy] = useState(false),
    [error, fail] = useState('')
  const lock = useRef(false)
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (lock.current) return
    const form = new FormData(event.currentTarget)
    lock.current = true
    setBusy(true)
    fail('')
    try {
      if (session !== getSessionId()) throw new Error('登录身份已变更')
      if (!preview) {
        const files = form.getAll('files').filter((f): f is File => f instanceof File && !!f.name)
        const raw = String(form.get('text') ?? '').trim()
        if ((!raw && !files.length) || (raw && files.length)) throw new Error('请选择文件或粘贴内容，二者选其一。')
        if (raw) files.push(new File([raw], raw.startsWith('{') ? 'manual.json' : 'manual.txt'))
        if (
          files.length > 8 ||
          files.some(f => f.size > 2 * 1024 * 1024) ||
          files.reduce((n, f) => n + f.size, 0) > 5 * 1024 * 1024
        )
          throw new Error('最多 8 个文件，单文件上限 2 MiB，合计上限 5 MiB。')
        const body = new FormData()
        for (const f of files) body.append('file', f)
        for (const k of ['format', 'module']) body.set(k, String(form.get(k) ?? ''))
        body.set('includeNonPollable', String(form.has('nonPollable')))
        const parsed = await http.upload<Preview>(`${path}/parse`, body, getSessionSignal())
        if (session === getSessionId()) show(parsed)
      } else {
        const opToken = await silentOperationToken(OpTokenScopes.snmpConfigWrite, session)
        if (session !== getSessionId()) throw new Error('登录身份已变更')
        await http.post(
          path + '/import',
          {
            opToken,
            name: String(form.get('name')).trim(),
            description: form.get('description'),
            source: form.get('source'),
            sourceFormat: preview.format,
            entries: preview.entries,
            oids: preview.oids,
            warnings: preview.warnings
          },
          { silent: true, skipAuthRefresh: true }
        )
        if (session === getSessionId()) saved()
      }
    } catch (e) {
      fail(e instanceof Error ? e.message : '导入失败')
    } finally {
      lock.current = false
      setBusy(false)
    }
  }
  return (
    <Dialog
      open
      onOpenChange={open => {
        if (!open && !lock.current) close()
      }}
    >
      <DialogContent className="max-h-[85dvh] overflow-y-auto sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>导入 OID 库</DialogTitle>
        </DialogHeader>
        <form onSubmit={submit}>
          <fieldset className="grid gap-3" disabled={busy}>
            <label>
              库名称
              <Input name="name" required={!!preview} maxLength={255} />
            </label>
            <label>
              来源
              <Input name="source" defaultValue="manual" maxLength={64} />
            </label>
            <label>
              说明
              <Textarea name="description" maxLength={1000} />
            </label>
            <div className="grid gap-3" onChange={() => show(null)}>
              <label>
                选择 OID 文件
                <Input type="file" multiple name="files" accept=".my,.mib,.smi,.txt,.json,.tsv,.csv" />
              </label>
              <label>
                或粘贴 OID 内容
                <Textarea name="text" placeholder="sysName=1.3.6.1.2.1.1.5.0" />
              </label>
              <label>
                文件格式
                <ChoiceField
                  name="format"
                  defaultValue="auto"
                  aria-label="文件格式"
                  options={['auto', 'mib', 'smi', 'my', 'text', 'csv', 'tsv', 'json'].map(f => ({
                    value: f,
                    label: f === 'auto' ? '自动识别' : f
                  }))}
                />
              </label>
              <label>
                模块过滤
                <Input name="module" />
              </label>
              <label>
                <Checkbox name="nonPollable" onCheckedChange={() => show(null)} /> 包含不可轮询条目
              </label>
            </div>
            {preview && (
              <div role="status">
                已解析 {preview.stats.parsed} 项，接受 {preview.stats.accepted} 项，跳过 {preview.stats.skipped} 项。
                {preview.warnings.map((w, i) => (
                  <p key={i}>
                    {w.line ? `第 ${w.line} 行：` : ''}
                    {w.message}
                  </p>
                ))}
              </div>
            )}
            {preview && <EntryTable entries={preview.entries} />}
            {error && <p role="alert">{error}</p>}
            <Button type="submit" disabled={busy || (!!preview && !Object.keys(preview.oids).length)}>
              {busy ? '正在处理…' : preview ? '确认导入' : '解析预览'}
            </Button>
          </fieldset>
        </form>
      </DialogContent>
    </Dialog>
  )
}
