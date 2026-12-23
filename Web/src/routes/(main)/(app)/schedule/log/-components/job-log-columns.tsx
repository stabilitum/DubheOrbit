import type { ColumnDef } from '@tanstack/react-table'
import { TextCell } from '@/components/text-cell'
import { runStates, type ScriptRun } from '@/lib/api/scripts'
import type { DataTableFeatures } from '@/lib/data-table-features'

export function createJobLogColumns(offset: number): ColumnDef<DataTableFeatures, ScriptRun>[] {
  return [
    { id: 'index', header: '序号', cell: ({ row }) => offset + row.index + 1 },
    { accessorKey: 'name', header: '脚本名称', cell: ({ row }) => <TextCell value={row.original.name} /> },
    { accessorKey: 'event', header: '触发事件', cell: ({ row }) => <TextCell value={row.original.event} /> },
    {
      accessorKey: 'status',
      header: '执行状态',
      cell: ({ row }) => runStates[row.original.status] ?? row.original.status
    },
    {
      accessorKey: 'startedAt',
      header: '开始时间',
      cell: ({ row }) => new Date(row.original.startedAt).toLocaleString()
    },
    {
      accessorKey: 'finishedAt',
      header: '结束时间',
      cell: ({ row }) => (
        <TextCell value={row.original.finishedAt == null ? null : new Date(row.original.finishedAt).toLocaleString()} />
      )
    },
    { accessorKey: 'runId', header: '运行 ID', cell: ({ row }) => <TextCell value={row.original.runId} /> }
  ]
}
