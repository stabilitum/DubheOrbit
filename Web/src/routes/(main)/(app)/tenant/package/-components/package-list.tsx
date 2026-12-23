import { useCallback, useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { Eye } from 'lucide-react'

import { PlatformDirectory, type PlatformEntry } from '@/components/platform-directory'
import { TextCell } from '@/components/text-cell'
import { Button } from '@/components/ui/button'
import type { DataTableFeatures } from '@/lib/data-table-features'

import { PackageDetailDrawer } from './package-detail-drawer'

export function PackageList() {
  const [detailId, setDetailId] = useState<string | null>(null)
  const buildColumns = useCallback(
    (offset: number): ColumnDef<DataTableFeatures, PlatformEntry>[] => [
      { id: 'index', header: '序号', enableHiding: false, cell: ({ row }) => offset + row.index + 1 },
      { accessorKey: 'name', header: '名称', cell: ({ row }) => <TextCell value={row.original.name} /> },
      { accessorKey: 'code', header: '代码' },
      {
        id: 'actions',
        header: '操作',
        enableHiding: false,
        cell: ({ row }) => (
          <Button variant="ghost" size="icon-sm" aria-label="套餐详情" onClick={() => setDetailId(row.original.id)}>
            <Eye />
          </Button>
        )
      }
    ],
    []
  )
  return (
    <PlatformDirectory kind="packages" buildColumns={buildColumns}>
      {detailId && <PackageDetailDrawer key={detailId} packageId={detailId} onClose={() => setDetailId(null)} />}
    </PlatformDirectory>
  )
}
