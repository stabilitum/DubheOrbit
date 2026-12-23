import type { ColumnDef } from '@tanstack/react-table'

import { Building2, ChevronRight } from 'lucide-react'

import { FlagBadge } from '@/components/data-badge'
import { Button } from '@/components/ui/button'
import { StatusCell } from '@/components/status-cell'
import type { DeptResp } from '@/lib/api/dept'
import { EMPTY_PLACEHOLDER } from '@/lib/constants'
import type { DataTableFeatures } from '@/lib/data-table-features'
import { cn } from 'cn'

export function createDeptColumns(
  showDetails: (dept: DeptResp) => void,
  addChild: (dept: DeptResp) => void,
  selectedId: DeptResp['id'] | null
): ColumnDef<DataTableFeatures, DeptResp>[] {
  return [
    {
      accessorKey: 'name',
      header: '部门名称',
      enableHiding: false,
      cell: ({ row }) => {
        const dept = row.original
        const canExpand = row.getCanExpand()
        const isExpanded = row.getIsExpanded()
        const depth = row.depth

        return (
          <div className="flex items-center gap-2" style={{ paddingLeft: `${depth * 24}px` }}>
            {canExpand ? (
              <button
                type="button"
                onClick={e => {
                  e.stopPropagation()
                  row.toggleExpanded()
                }}
                aria-label={isExpanded ? `收起${dept.name}` : `展开${dept.name}`}
                className="flex size-5 shrink-0 items-center justify-center rounded-xs text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
              >
                <ChevronRight
                  className={cn('size-4 transition-transform duration-200', isExpanded && 'rotate-90 text-foreground')}
                />
              </button>
            ) : (
              <span className="size-5 shrink-0" />
            )}

            <Building2 className="size-4 shrink-0 text-muted-foreground" />

            <button
              type="button"
              disabled={!dept.canReadDetail}
              aria-pressed={dept.id === selectedId}
              onClick={() => showDetails(dept)}
              className="truncate text-sm hover:underline aria-pressed:font-semibold aria-pressed:text-primary"
            >
              {dept.name}
            </button>
          </div>
        )
      }
    },
    {
      accessorKey: 'status',
      header: '状态',
      cell: ({ row }) => <StatusCell status={row.original.status} />
    },
    {
      accessorKey: 'sort',
      header: '排序',
      cell: ({ row }) => <span>{row.original.sort}</span>
    },
    {
      accessorKey: 'isSystem',
      header: '系统内置',
      cell: ({ row }) => <FlagBadge active={row.original.isSystem} activeLabel="内置" inactiveLabel="自定义" />
    },
    { accessorKey: 'description', header: '备注', cell: ({ row }) => row.original.description || EMPTY_PLACEHOLDER },
    { accessorKey: 'memberCount', header: '直属成员' },
    { accessorKey: 'roleCount', header: '角色数' },
    {
      id: 'actions',
      header: () => <div className="text-center">操作</div>,
      enableHiding: false,
      cell: ({ row }) => (
        <>
          <Button
            size="sm"
            variant="link"
            disabled={!row.original.canReadDetail}
            onClick={() => showDetails(row.original)}
          >
            查看
          </Button>
          {row.original.canCreateChild && (
            <Button size="sm" variant="link" onClick={() => addChild(row.original)}>
              新增部门
            </Button>
          )}
        </>
      )
    }
  ]
}
