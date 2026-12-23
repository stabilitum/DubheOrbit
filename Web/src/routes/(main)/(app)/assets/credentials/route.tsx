import { ChoiceField } from '@/components/choice-field'
import { useCallback, useState } from 'react'
import { createFileRoute } from '@tanstack/react-router'
import { useQueryClient } from '@tanstack/react-query'
import type { ColumnDef, PaginationState } from '@tanstack/react-table'
import { BatchActions } from '@/components/batch-actions'
import { DataTable } from '@/components/data-table'
import { ListPageCard } from '@/components/list-page-card'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useFullscreenTransition } from '@/hooks/use-fullscreen-transition'
import { useListTable } from '@/hooks/use-list-table'
import { usePermission } from '@/hooks/use-permission'
import {
  categories,
  credentialProtocols,
  listCredentials,
  modes,
  type Credential,
  type CredentialScope
} from '@/lib/api/credentials'
import type { PageResp } from '@/lib/api/types'
import { getSessionId } from '@/lib/auth-session'
import type { DataTableFeatures } from '@/lib/data-table-features'
import { IamPermissions } from '@/security/iam-permissions'
import { CredentialEditor, type Intent } from './-editor'

export const Route = createFileRoute('/(main)/(app)/assets/credentials')({ component: Credentials })
function Credentials() {
  const session = getSessionId()
  const [scope, setScope] = useState<CredentialScope>('accounts')
  return (
    <Tabs value={scope} onValueChange={next => setScope(next === 'templates' ? next : 'accounts')}>
      <TabsList variant="line" aria-label="凭据管理">
        <TabsTrigger value="accounts">账户凭据</TabsTrigger>
        <TabsTrigger value="templates">账户模板</TabsTrigger>
      </TabsList>
      <TabsContent value={scope}>
        <CredentialList key={`${session}:${scope}`} session={session} scope={scope} />
      </TabsContent>
    </Tabs>
  )
}
function CredentialList({ session, scope }: { session: string | null; scope: CredentialScope }) {
  const client = useQueryClient()
  const perms = usePermission()
  const manage = perms.hasPermission(IamPermissions.assetsCredentialManage)
  const fullscreen = useFullscreenTransition()
  const [keyword, search] = useState('')
  const [protocol, setProtocol] = useState('')
  const [category, setCategory] = useState('')
  const [batch, setBatch] = useState(false)
  const [picked, pick] = useState<Credential[]>([])
  const [intent, edit] = useState<Intent | null>(null)
  const buildQuery = useCallback(
    ({ pageIndex, pageSize }: PaginationState) => ({
      queryKey: ['credentials', session, scope, keyword, protocol, category, pageIndex, pageSize],
      queryFn: (signal: AbortSignal) =>
        listCredentials({ scope, keyword, protocol, category, page: pageIndex + 1, pageSize }, signal)
    }),
    [session, scope, keyword, protocol, category]
  )
  const buildColumns = useCallback(() => {
    const cols: ColumnDef<DataTableFeatures, Credential>[] = []
    if (batch && manage)
      cols.push({
        id: 'select',
        header: ({ table }) => {
          const rows = table.getRowModel().rows.map(row => row.original)
          return (
            <input
              type="checkbox"
              aria-label="选择本页"
              checked={rows.length > 0 && rows.every(r => picked.some(p => p.id === r.id))}
              onChange={e => {
                const keep = picked.filter(p => !rows.some(r => r.id === p.id))
                pick(e.target.checked ? [...keep, ...rows] : keep)
              }}
            />
          )
        },
        cell: ({ row }) => (
          <input
            type="checkbox"
            aria-label={`选择 ${row.original.name}`}
            checked={picked.some(p => p.id === row.original.id)}
            onChange={e =>
              pick(e.target.checked ? [...picked, row.original] : picked.filter(r => r.id !== row.original.id))
            }
          />
        )
      })
    cols.push(
      { accessorKey: 'name', header: scope === 'templates' ? '模板名称' : '凭据名称' },
      { accessorKey: 'username', header: '账户名称' },
      {
        accessorKey: 'category',
        header: '分类',
        cell: ({ row }) => categories[row.original.category] ?? row.original.category
      },
      {
        accessorKey: 'protocol',
        header: '接入协议',
        cell: ({ row }) =>
          credentialProtocols.find(p => p.value === row.original.protocol)?.label ?? row.original.protocol
      },
      {
        accessorKey: 'authType',
        header: '认证方式',
        cell: ({ row }) => modes[row.original.authType] ?? row.original.authType
      },
      {
        accessorKey: 'description',
        header: '备注',
        cell: ({ row }) => row.original.description || '—'
      },
      {
        accessorKey: 'updatedAt',
        header: '更新时间',
        cell: ({ row }) => (row.original.updatedAt ? new Date(row.original.updatedAt).toLocaleString() : '—')
      },
      {
        id: 'actions',
        header: '操作',
        cell: ({ row }) => (
          <>
            <Button variant="link" onClick={() => edit({ kind: 'inspect', rows: [row.original] })}>
              属性
            </Button>
            {manage && (
              <Button variant="link" onClick={() => edit({ kind: 'delete', rows: [row.original] })}>
                删除
              </Button>
            )}
          </>
        )
      }
    )
    return cols
  }, [batch, manage, picked, scope])
  const { query, table, resetPage } = useListTable<Credential, PageResp<Credential>>({
    buildQuery,
    buildColumns,
    getRowId: r => r.id,
    showPreviousRows: false
  })
  const reset = () => {
    resetPage()
    pick([])
  }
  return (
    <ListPageCard
      title={scope === 'templates' ? '账户模板' : '账户凭据'}
      fullscreen={fullscreen}
      filters={
        <>
          <Input
            className="w-64"
            aria-label="搜索凭据"
            placeholder="搜索名称、账户或备注"
            maxLength={128}
            value={keyword}
            onChange={e => {
              search(e.target.value)
              reset()
            }}
          />
          <ChoiceField
            aria-label="接入协议"
            value={protocol}
            onValueChange={value => {
              setProtocol(value)
              reset()
            }}
            options={[
              { value: '', label: '全部协议' },
              ...credentialProtocols.map(p => ({ value: p.value, label: p.label }))
            ]}
          />
          {scope === 'accounts' && (
            <ChoiceField
              aria-label="凭据分类"
              value={category}
              onValueChange={value => {
                setCategory(value)
                reset()
              }}
              options={[
                { value: '', label: '全部分类' },
                ...Object.entries(categories)
                  .filter(([k]) => k !== 'account-template')
                  .map(([k, v]) => ({ value: k, label: v }))
              ]}
            />
          )}
        </>
      }
      actions={
        <>
          {!batch && perms.hasPermission(IamPermissions.assetsCredentialCreate) && (
            <Button onClick={() => edit({ kind: 'create', rows: [] })}>
              {scope === 'accounts' ? '新增凭据' : '新增模板'}
            </Button>
          )}
          {manage && (
            <BatchActions
              active={batch}
              toggle={() => {
                setBatch(!batch)
                pick([])
              }}
              canEdit={picked.length > 0}
              canDelete={picked.length > 0}
              edit={() => edit({ kind: 'bulk', rows: picked })}
              remove={() => edit({ kind: 'delete', rows: picked })}
            />
          )}
        </>
      }
    >
      <DataTable
        table={table}
        isLoading={query.isPending}
        isError={query.isError}
        isShowingPreviousRows={false}
        onRetry={() => void query.refetch()}
      />
      {intent && (
        <CredentialEditor
          intent={intent}
          session={session}
          scope={scope}
          writable={intent.kind === 'create' ? perms.hasPermission(IamPermissions.assetsCredentialCreate) : manage}
          close={() => edit(null)}
          saved={ids => {
            pick(current => current.filter(r => !ids.includes(r.id)))
            void client.invalidateQueries({ queryKey: ['credentials', session] })
          }}
        />
      )}
    </ListPageCard>
  )
}
