import type { ColumnDef } from '@tanstack/react-table'
import { Link } from '@tanstack/react-router'
import { TextCell } from '@/components/text-cell'
import { Button } from '@/components/ui/button'
import type { EventTask } from '@/lib/api/scripts'
import type { DataTableFeatures } from '@/lib/data-table-features'
import { events } from '../../../scripts/-model'

export function createJobColumns(
  offset: number,
  open: (id: string) => void
): ColumnDef<DataTableFeatures, EventTask>[] {
  return [
    { id: 'index', header: '序号', cell: ({ row }) => offset + row.index + 1 },
    { accessorKey: 'name', header: '脚本名称', cell: ({ row }) => <TextCell value={row.original.name} /> },
    {
      accessorKey: 'event',
      header: '触发方式',
      cell: ({ row }) => events[row.original.event as keyof typeof events] ?? row.original.event
    },
    {
      accessorKey: 'nextRunAt',
      header: '下次运行',
      cell: ({ row }) => (
        <TextCell value={row.original.nextRunAt == null ? null : new Date(row.original.nextRunAt).toLocaleString()} />
      )
    },
    { accessorKey: 'handler', header: '处理函数', cell: ({ row }) => <TextCell value={row.original.handler} /> },
    {
      id: 'status',
      header: '状态',
      cell: ({ row }) => (!row.original.scriptEnabled ? '脚本停用' : row.original.bindingEnabled ? '启用' : '绑定停用')
    },
    {
      id: 'actions',
      header: '操作',
      cell: ({ row }) => (
        <div className="flex items-center gap-2">
          <Button variant="link" onClick={() => open(row.original.scriptId)}>
            属性
          </Button>
          <Link
            className="text-sm text-primary hover:underline"
            to="/schedule/log"
            search={{ jobId: row.original.scriptId }}
          >
            脚本执行日志
          </Link>
        </div>
      )
    }
  ]
}
