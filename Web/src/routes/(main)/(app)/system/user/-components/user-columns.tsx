import type { ColumnDef } from '@tanstack/react-table'
import { Eye, KeyRound, Pen, ShieldCheck, Trash2 } from 'lucide-react'

import { TagList } from '@/components/data-badge'
import { RowActionsMenu } from '@/components/row-actions-menu'
import { StatusCell } from '@/components/status-cell'
import { TextCell } from '@/components/text-cell'
import { Avatar, AvatarFallback } from '@/components/ui/avatar'
import { Button } from '@/components/ui/button'
import { DropdownMenuGroup, DropdownMenuItem, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import type { DirectoryUser } from '@/lib/api/user-directory'
import type { DataTableFeatures } from '@/lib/data-table-features'
import { getInitials } from '@/lib/utils'

export type UserAction = 'detail' | 'edit' | 'resetPassword' | 'assignRoles' | 'delete'

function NicknameCell({ user }: { user: DirectoryUser }) {
  const name = user.nickname || user.username

  return (
    <div className="flex items-center gap-2">
      <Avatar>
        <AvatarFallback>{getInitials(name)}</AvatarFallback>
      </Avatar>
      <span className="max-w-56 min-w-0 truncate" title={name}>
        {name}
      </span>
    </div>
  )
}

function RowActions({
  user,
  onAction
}: {
  user: DirectoryUser
  onAction: (action: UserAction, user: DirectoryUser) => void
}) {
  if (!user.canReadDetail) return '—'
  const canUpdate = user.editable
  const canResetPassword = user.canResetPassword
  const canAssignRoles = user.editable && user.canAssignRoles
  const canDelete = user.canDelete
  const hasSecondaryActions = canUpdate || canResetPassword || canAssignRoles || canDelete

  return (
    <RowActionsMenu
      showMenu={hasSecondaryActions}
      primary={
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label="属性"
          title="用户详情"
          onClick={() => onAction('detail', user)}
        >
          <Eye />
        </Button>
      }
    >
      {canUpdate && (
        <DropdownMenuGroup>
          <DropdownMenuItem onClick={() => onAction('edit', user)}>
            <Pen />
            修改用户
          </DropdownMenuItem>
        </DropdownMenuGroup>
      )}
      {(canResetPassword || canAssignRoles) && (
        <>
          <DropdownMenuSeparator />
          <DropdownMenuGroup>
            {canResetPassword && (
              <DropdownMenuItem onClick={() => onAction('resetPassword', user)}>
                <KeyRound />
                重置密码
              </DropdownMenuItem>
            )}
            {canAssignRoles && (
              <DropdownMenuItem onClick={() => onAction('assignRoles', user)}>
                <ShieldCheck />
                分配角色
              </DropdownMenuItem>
            )}
          </DropdownMenuGroup>
        </>
      )}
      {canDelete && (
        <>
          <DropdownMenuSeparator />
          <DropdownMenuItem variant="destructive" onClick={() => onAction('delete', user)}>
            <Trash2 />
            删除
          </DropdownMenuItem>
        </>
      )}
    </RowActionsMenu>
  )
}

export function createUserColumns(onAction: (action: UserAction, user: DirectoryUser) => void, rowOffset: number) {
  const columns: ColumnDef<DataTableFeatures, DirectoryUser>[] = [
    {
      id: 'index',
      header: '序号',
      enableHiding: false,
      cell: ({ row }) => <div className="tabular-nums">{rowOffset + row.index + 1}</div>
    },
    {
      accessorKey: 'nickname',
      header: '昵称',
      cell: ({ row }) => <NicknameCell user={row.original} />
    },
    {
      accessorKey: 'username',
      header: '用户名',
      cell: ({ row }) => row.original.username
    },
    {
      accessorKey: 'status',
      header: '状态',
      cell: ({ row }) => <StatusCell status={row.original.status ? 1 : 2} />
    },
    {
      accessorKey: 'groups',
      header: '所属部门',
      cell: ({ row }) => <TextCell value={row.original.groups.join('、')} />
    },
    {
      accessorKey: 'roleNames',
      header: '角色',
      cell: ({ row }) => <TagList items={row.original.roleNames ?? []} max={1} />
    },
    { accessorKey: 'phone', header: '手机号', cell: ({ row }) => <TextCell value={row.original.phone} /> },
    { accessorKey: 'email', header: '邮箱', cell: ({ row }) => <TextCell value={row.original.email} /> },
    {
      accessorKey: 'createdAt',
      header: '创建时间',
      cell: ({ row }) => (row.original.createdAt ? new Date(row.original.createdAt).toLocaleString() : '—')
    },
    {
      accessorKey: 'updatedAt',
      header: '修改时间',
      cell: ({ row }) => (row.original.updatedAt ? new Date(row.original.updatedAt).toLocaleString() : '—')
    },
    {
      id: 'actions',
      header: '操作',
      enableHiding: false,
      cell: ({ row }) => <RowActions user={row.original} onAction={onAction} />
    }
  ]

  return columns
}
