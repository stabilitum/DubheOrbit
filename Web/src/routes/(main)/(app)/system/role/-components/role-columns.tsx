import type { ColumnDef } from '@tanstack/react-table'

import { Eye, PenLine, ShieldCheck, Trash2, Users } from 'lucide-react'

import { FlagBadge, TypeBadge, type TypeTone } from '@/components/data-badge'
import { RowActionsMenu } from '@/components/row-actions-menu'
import { Button } from '@/components/ui/button'
import { DropdownMenuGroup, DropdownMenuItem, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import { DATA_SCOPE_MAP, type DataScope } from '@/lib/api/role'
import { StatusCell } from '@/components/status-cell'
import { TextCell } from '@/components/text-cell'
import type { DataTableFeatures } from '@/lib/data-table-features'

export interface DirectoryRole {
  editable: boolean
  deletable: boolean
  systemBuiltin: boolean
  id: string
  name: string
  code: string
  dataScope: DataScope
  groupName: string
  description: string
  status: boolean
  canReadDetail: boolean
  featureCount: number
  apiCount: number
  userCount: number
}

export type RoleAction = 'detail' | 'edit' | 'members' | 'delete'

const DATA_SCOPE_TONES: Record<DataScope, TypeTone> = {
  1: 'blue',
  2: 'teal',
  3: 'teal',
  4: 'neutral',
  5: 'violet'
}

export function DataScopeBadge({ scope }: { scope: DataScope }) {
  return <TypeBadge tone={DATA_SCOPE_TONES[scope]} label={DATA_SCOPE_MAP[scope]} />
}

function RowActions({
  role,
  onAction
}: {
  role: DirectoryRole
  onAction: (action: RoleAction, role: DirectoryRole) => void
}) {
  if (!role.canReadDetail) return '—'

  return (
    <RowActionsMenu
      primary={
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label="属性"
          title="角色详情"
          onClick={() => onAction('detail', role)}
        >
          <Eye />
        </Button>
      }
    >
      <DropdownMenuGroup>
        <DropdownMenuItem disabled={!role.editable} onClick={() => onAction('edit', role)}>
          <PenLine />
          修改角色
        </DropdownMenuItem>
        <DropdownMenuItem onClick={() => onAction('members', role)}>
          <Users />
          成员管理
        </DropdownMenuItem>
      </DropdownMenuGroup>
      <DropdownMenuSeparator />
      <DropdownMenuItem variant="destructive" disabled={!role.deletable} onClick={() => onAction('delete', role)}>
        <Trash2 />
        删除
      </DropdownMenuItem>
    </RowActionsMenu>
  )
}

/** Builds the role table columns; the serial number follows the row's index in the full data set. */
export function createRoleColumns(
  onAction: (action: RoleAction, role: DirectoryRole) => void
): ColumnDef<DataTableFeatures, DirectoryRole>[] {
  return [
    {
      id: 'index',
      header: '序号',
      enableHiding: false,
      cell: ({ row }) => <span className="tabular-nums">{row.index + 1}</span>
    },
    {
      accessorKey: 'name',
      header: '角色名称',
      cell: ({ row }) => (
        <div className="flex items-center gap-2">
          <span>{row.original.name}</span>
          <FlagBadge active={row.original.systemBuiltin} activeLabel="内置" icon={<ShieldCheck />} />
        </div>
      )
    },
    {
      accessorKey: 'code',
      header: '角色编码',
      cell: ({ row }) => <span>{row.original.code}</span>
    },
    { accessorKey: 'groupName', header: '所属部门', cell: ({ row }) => <TextCell value={row.original.groupName} /> },
    { accessorKey: 'status', header: '状态', cell: ({ row }) => <StatusCell status={row.original.status ? 1 : 2} /> },
    { accessorKey: 'description', header: '描述', cell: ({ row }) => <TextCell value={row.original.description} /> },
    { accessorKey: 'featureCount', header: '已配置功能' },
    { accessorKey: 'apiCount', header: '套餐内接口' },
    { accessorKey: 'userCount', header: '可见绑定用户' },
    {
      id: 'actions',
      header: '操作',
      enableHiding: false,
      cell: ({ row }) => <RowActions role={row.original} onAction={onAction} />
    }
  ]
}
