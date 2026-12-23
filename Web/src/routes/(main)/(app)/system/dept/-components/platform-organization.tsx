import { useRef, useState } from 'react'
import { useQueries, useQuery, useQueryClient } from '@tanstack/react-query'

import { EntityDrawer } from '@/components/entity-drawer'
import { PaginationArrow } from '@/components/pagination-arrow'
import { operationAuthorization } from '@/components/platform-verification'
import { TableSearch } from '@/components/table-search'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { platformDepartmentQuery, type DepartmentProperties, type DeptResp } from '@/lib/api/dept'
import type { PageResp } from '@/lib/api/types'
import { http } from '@/lib/http'
import { OpTokenScopes } from '@/security/op-token-scopes'
import { RootDepartmentDialog } from '../../../tenant/management/-components/department-root-dialog'
import type { TenantDirectoryEntry } from '../../../tenant/management/-components/tenant-detail-drawer'
import { DepartmentMoveAction } from './department-move-action'
import { DepartmentDetail, DepartmentTree, DepartmentWorkbench } from './department-workbench'
import { DeptMembers } from './dept-members'
import { DepartmentPropertyEditor } from './dept-property-editor'
import { OperatorAccountAction } from './operator-account-action'

const PAGE_SIZE = 20

/** 公司按页读取。展开公司时加载部门，筛选时检索本页公司的部门。 */
export function PlatformOrganization({ session }: { session: string }) {
  const [page, setPage] = useState(1)
  const [keyword, setKeyword] = useState('')
  const [code, setCode] = useState('')
  const [selected, select] = useState<string | null>(null)
  const [creating, create] = useState<{ code: string; parent?: DeptResp } | null>(null)
  const [opened, setOpened] = useState<Set<string>>(() => new Set())
  const [filtering, setFiltering] = useState(false)
  const [change, setChange] = useState<{ tenant: TenantDirectoryEntry; dept: DeptResp; session: string } | null>(null)
  const client = useQueryClient()
  const tenants = useQuery({
    queryKey: ['platform', session, 'tenants', { keyword, page, purpose: 'organization' }],
    queryFn: ({ signal }) =>
      http.get<PageResp<TenantDirectoryEntry>>('/platform/tenants', {
        signal,
        query: { page, pageSize: PAGE_SIZE, keyword }
      })
  })
  const companies = tenants.isSuccess ? tenants.data.list : []
  const trees = useQueries({
    queries: companies.map(company => ({
      ...platformDepartmentQuery(session, company.code),
      enabled: filtering || opened.has(company.code)
    }))
  })
  const originals = new Map<string, { code: string; department?: DeptResp }>()
  const roots = companies.map((company, i): DeptResp => {
    const rootId = 'company:' + company.code
    originals.set(rootId, { code: company.code })
    function departmentNode(dept: DeptResp, parentId: string): DeptResp {
      const id = rootId + ':' + dept.id
      originals.set(id, { code: company.code, department: dept })
      return { ...dept, id, parentId, children: dept.children?.map(child => departmentNode(child, id)) }
    }
    return {
      id: rootId,
      parentId: null,
      name: company.name,
      code: company.code,
      description: null,
      isSystem: company.isSystem,
      status: company.enabled ? 1 : 2,
      sort: i,
      children: trees[i].isSuccess ? trees[i].data?.map(node => departmentNode(node, rootId)) : []
    }
  })
  const tenantIndex = companies.findIndex(company => company.code === code)
  const tenant = companies[tenantIndex]
  const units = trees[tenantIndex]
  const department = selected !== null ? originals.get(selected)?.department : undefined
  function selectNode(node?: DeptResp) {
    const target = node ? originals.get(String(node.id)) : undefined
    setCode(target?.code ?? '')
    select(node ? String(node.id) : null)
    create(null)
    setChange(null)
  }
  function changePage(next: number) {
    setPage(next)
    selectNode()
  }
  function refresh() {
    void tenants.refetch()
    for (const [i, company] of companies.entries()) {
      if (filtering || opened.has(company.code)) void trees[i].refetch()
    }
  }

  return (
    <>
      <DepartmentWorkbench
        refresh={refresh}
        fetching={tenants.isFetching || trees.some(tree => tree.isFetching)}
        tree={
          <section aria-label="公司与部门" className="min-h-0 min-w-0">
            <DepartmentTree
              nodes={roots}
              selected={selected}
              select={selectNode}
              loading={tenants.isPending}
              error={tenants.isError}
              retry={refresh}
              directory={{
                isCompany: node => node.parentId === null,
                load: ids => {
                  setOpened(before => {
                    const next = new Set(before)
                    for (const id of ids) {
                      const item = originals.get(id)
                      if (item && !item.department) next.add(item.code)
                    }
                    return next
                  })
                },
                setFiltering,
                companyState: node => {
                  const tree = trees[companies.findIndex(company => company.code === node.code)]
                  if (tree?.isError)
                    return (
                      <Button variant="ghost" size="sm" onClick={() => void tree.refetch()}>
                        重新加载{node.name}的部门
                      </Button>
                    )
                  return tree?.isFetching ? (
                    <span role="status" className="px-3 text-xs">
                      正在读取{node.name}的部门…
                    </span>
                  ) : null
                },
                footer: (
                  <div className="shrink-0 border-t p-2">
                    <TableSearch
                      clearable
                      className="md:w-full"
                      placeholder="查找公司名称或租户代码"
                      maxLength={128}
                      onSearch={value => {
                        setKeyword(value)
                        changePage(1)
                      }}
                    />
                    <nav aria-label="公司目录分页" className="flex h-9 items-center justify-center gap-2">
                      <PaginationArrow direction="previous" disabled={page <= 1} onClick={() => changePage(page - 1)} />
                      <span className="text-sm">第 {page} 页</span>
                      <PaginationArrow
                        direction="next"
                        disabled={!tenants.isSuccess || page * PAGE_SIZE >= tenants.data.total}
                        onClick={() => changePage(page + 1)}
                      />
                    </nav>
                  </div>
                )
              }}
            />
          </section>
        }
      >
        <section aria-label="组织详情" className="min-h-0 min-w-0">
          <DepartmentDetail
            department={department}
            company={department ? undefined : tenant}
            message={tenant && !department ? '请选择部门' : undefined}
            actions={
              tenant && !department && tenant.enabled && selected === 'company:' + tenant.code ? (
                <Button onClick={() => create({ code: tenant.code })}>新增部门</Button>
              ) : department && tenant ? (
                <>
                  {department.code && <span className="text-xs text-muted-foreground">{department.code}</span>}
                  {department.editable && (
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => setChange({ tenant, dept: department, session })}
                    >
                      编辑部门属性
                    </Button>
                  )}
                  {department.editable && department.parentId && units?.data && (
                    <DepartmentMoveAction
                      key={[session, tenant.code, department.id].join(':')}
                      session={session}
                      tenant={tenant}
                      dept={department}
                      tree={units.data}
                      saved={() => {
                        void client.invalidateQueries({ queryKey: ['platform', session] })
                      }}
                    />
                  )}
                  {department.canCreateChild && (
                    <Button onClick={() => create({ code: tenant.code, parent: department })}>新增部门</Button>
                  )}
                  {tenant.isSystem && tenant.enabled && department.status === 1 && !department.isSystem && (
                    <OperatorAccountAction
                      key={department.id}
                      session={session}
                      department={department}
                      code={tenant.code}
                    />
                  )}
                </>
              ) : null
            }
          >
            {department && tenant ? (
              <DeptMembers key={tenant.code + ':' + department.id} id={department.id} platformTenant={tenant.code} />
            ) : undefined}
          </DepartmentDetail>
        </section>
      </DepartmentWorkbench>
      {tenant && creating?.code === tenant.code && (
        <RootDepartmentDialog
          tenant={tenant}
          parent={creating.parent}
          session={session}
          close={() => create(null)}
          saved={() => {
            create(null)
            setOpened(previous => new Set(previous).add(tenant.code))
            void units?.refetch()
          }}
        />
      )}
      {tenant &&
        department &&
        change?.tenant.code === tenant.code &&
        change.dept.id === department.id &&
        change.session === session && (
          <PlatformDepartmentEditor
            {...change}
            close={() => setChange(null)}
            saved={() => {
              setChange(null)
              setOpened(previous => new Set(previous).add(tenant.code))
              void units?.refetch()
            }}
          />
        )}
    </>
  )
}

function PlatformDepartmentEditor({
  tenant,
  dept,
  session,
  close,
  saved
}: {
  tenant: TenantDirectoryEntry
  dept: DeptResp
  session: string
  close: () => void
  saved: () => void
}) {
  const submitting = useRef(false)
  const verification = operationAuthorization(session)
  const display = ({ name, sortOrder, remark }: DepartmentProperties) => ({ name, sortOrder, remark })
  return (
    <EntityDrawer
      open
      title="编辑部门属性"
      description={`${tenant.name}（${tenant.code}） · ${dept.name}`}
      onClose={close}
      canClose={() => !submitting.current}
    >
      <DepartmentPropertyEditor
        dept={dept}
        session={session}
        onSaved={saved}
        onCancel={close}
        platformEdit={{
          ready: verification.ready,

          fields: (
            <>
              <label>
                变更原因
                <Input name="reason" required maxLength={256} />
              </label>
            </>
          ),
          save: async (before, after, form) => {
            submitting.current = true
            try {
              const opToken = await verification.authorize(
                `${OpTokenScopes.platformDepartmentEditPrefix}${tenant.code.toLowerCase()}:${dept.id}`
              )
              await http.post(
                `/platform/tenants/${encodeURIComponent(tenant.code)}/departments/${encodeURIComponent(dept.id)}/properties`,
                {
                  before: display(before),
                  after: display(after),
                  reason: form.get('reason'),
                  sessionEpoch: tenant.sessionEpoch,
                  opToken
                },
                { silent: true }
              )
            } finally {
              submitting.current = false
            }
          }
        }}
      />
    </EntityDrawer>
  )
}
