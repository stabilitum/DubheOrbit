import type { Dispatch, SetStateAction } from 'react'
import type { ColumnDef, PaginationState } from '@tanstack/react-table'
import { Checkbox } from '@/components/ui/checkbox'
import type { DataTableFeatures } from '@/lib/data-table-features'

/** 列表按当前页全选，翻页时保留其他页已选项目。 */
export function batchSelectionColumn<T extends { id: string; name: string }>(
  subject: string,
  data: T[],
  pagination: PaginationState,
  picked: string[],
  pick: Dispatch<SetStateAction<string[]>>
): ColumnDef<DataTableFeatures, T> {
  return pageSelectionColumn(subject, picked, pick, () =>
    data.slice(pagination.pageIndex * pagination.pageSize, (1 + pagination.pageIndex) * pagination.pageSize)
  )
}

/** 服务端分页直接使用当前页；本地分页由调用方限定可选行。 */
export function pageSelectionColumn<T extends { id: string; name: string }>(
  subject: string,
  picked: string[],
  pick: Dispatch<SetStateAction<string[]>>,
  pageRows?: () => T[],
  selectable?: (row: T) => boolean
): ColumnDef<DataTableFeatures, T> {
  return {
    id: 'select',
    header: ({ table }) => {
      const page = (pageRows ? pageRows() : table.getRowModel().rows.map(row => row.original))
        .filter(r => !selectable || selectable(r))
        .map(r => r.id)
      return (
        <Checkbox
          indeterminate={page.some(id => picked.includes(id)) && !page.every(id => picked.includes(id))}
          aria-label={`选择本页${subject}`}
          checked={!!page.length && page.every(id => picked.includes(id))}
          onCheckedChange={checked =>
            pick(prev => (checked ? [...new Set([...prev, ...page])] : prev.filter(id => !page.includes(id))))
          }
        />
      )
    },
    cell: ({ row }: { row: { original: T } }) => (
      <Checkbox
        disabled={selectable && !selectable(row.original)}
        aria-label={`选择 ${row.original.name}`}
        checked={picked.includes(row.original.id)}
        onCheckedChange={checked =>
          pick(prev => (checked ? [...new Set([...prev, row.original.id])] : prev.filter(id => id !== row.original.id)))
        }
      />
    )
  }
}
