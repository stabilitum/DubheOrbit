import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { PenLine, Plus, Trash2 } from 'lucide-react'
import { EntityDrawer } from '@/components/entity-drawer'
import { QueryState } from '@/components/query-state'
import { Button } from '@/components/ui/button'
import { getDept, getDeptTree, type DeptResp } from '@/lib/api/dept'
import { getSessionId } from '@/lib/auth-session'
import { toDeptNodeData } from '@/lib/dept-tree'
import { buildTreeIndex } from '@/lib/tree-index'
import { DepartmentMoveAction } from './department-move-action'
import { DepartmentDetail, DepartmentTree, DepartmentWorkbench } from './department-workbench'
import { ChildDialog } from './dept-child-dialog'
import { DeptDeleteDialog } from './dept-delete-dialog'
import { DeptMembers } from './dept-members'
import { DepartmentPropertyEditor } from './dept-property-editor'

const EMPTY_TREE: DeptResp[] = []

export function DeptList() {
  const session = getSessionId()
  return <TenantDepartments key={session} session={session} />
}

function TenantDepartments({ session }: { session: string | null }) {
  const [selectedId, select] = useState<DeptResp['id'] | null>(null)
  const [parent, create] = useState<DeptResp | null>(null)
  const [editing, edit] = useState(false)
  const [deleting, remove] = useState<DeptResp | null>(null)
  const tree = useQuery({
    queryKey: ['adms-departments', session],
    queryFn: ({ signal }) => getDeptTree(undefined, signal)
  })
  const nodes = tree.data ?? EMPTY_TREE
  const index = useMemo(() => buildTreeIndex(toDeptNodeData(nodes), { cascade: false }), [nodes])
  const selected = tree.isSuccess && selectedId !== null ? index.nodeMap.get(String(selectedId))?.data : null
  const detail = useQuery({
    queryKey: ['adms-department', session, selectedId],
    queryFn: ({ signal }) => getDept(selectedId!, signal),
    enabled: Boolean(selected?.canReadDetail)
  })
  const dept = selected?.canReadDetail && detail.isSuccess ? detail.data : null
  function refresh() {
    void tree.refetch()
    if (selected?.canReadDetail) void detail.refetch()
  }
  const message =
    selected && !selected.canReadDetail ? (
      '无部门详情权限'
    ) : detail.isError ? (
      <QueryState state="error" onRetry={() => void detail.refetch()} />
    ) : selected && detail.isPending ? (
      '正在读取部门信息…'
    ) : undefined
  return (
    <>
      <DepartmentWorkbench
        refresh={refresh}
        fetching={tree.isFetching}
        actions={
          selected?.canCreateChild && (
            <Button onClick={() => create(selected)}>
              <Plus />
              新增部门
            </Button>
          )
        }
        tree={
          <DepartmentTree
            nodes={nodes}
            loading={tree.isPending}
            error={tree.isError}
            retry={refresh}
            selected={selected?.id ?? null}
            select={node => {
              select(node.id)
              edit(false)
            }}
          />
        }
      >
        <DepartmentDetail
          department={dept}
          message={message}
          actions={
            dept && (
              <>
                {dept.editable && (
                  <Button variant="outline" size="sm" onClick={() => edit(true)}>
                    <PenLine />
                    编辑属性
                  </Button>
                )}
                {session && dept.editable && dept.parentId && (
                  <DepartmentMoveAction session={session} dept={dept} tree={nodes} saved={refresh} />
                )}
                {dept.deletable && (
                  <Button variant="outline" size="sm" onClick={() => remove(selected ?? dept)}>
                    <Trash2 />
                    删除部门
                  </Button>
                )}
              </>
            )
          }
        >
          {dept &&
            (dept.canReadMembers ? (
              <DeptMembers key={dept.id} id={dept.id} />
            ) : (
              <p className="py-4 text-muted-foreground">无用户列表权限</p>
            ))}
        </DepartmentDetail>
      </DepartmentWorkbench>
      {parent && (
        <ChildDialog
          parent={parent}
          session={session}
          onClose={() => create(null)}
          onSaved={() => {
            create(null)
            refresh()
          }}
        />
      )}
      <EntityDrawer open={Boolean(dept?.editable && editing)} onClose={() => edit(false)} title="编辑部门属性">
        {dept?.editable && editing && (
          <DepartmentPropertyEditor
            key={dept.id}
            dept={dept}
            session={session}
            onCancel={() => edit(false)}
            onSaved={() => {
              edit(false)
              refresh()
            }}
          />
        )}
      </EntityDrawer>
      <DeptDeleteDialog
        dept={deleting}
        session={session}
        open={Boolean(deleting)}
        onClose={() => remove(null)}
        onDeleted={() => {
          remove(null)
          select(null)
        }}
      />
    </>
  )
}
