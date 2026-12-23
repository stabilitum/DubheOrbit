import { useState } from 'react'
import { createRoot } from 'react-dom/client'
import { type PaginationState, useTable } from '@tanstack/react-table'

import { TablePagination } from '../../src/components/table-pagination'
import { dataTableFeatures } from '../../src/lib/data-table-features'

function Fixture() {
  const [pagination, setPagination] = useState<PaginationState>({ pageIndex: 0, pageSize: 10 })
  const table = useTable({
    features: dataTableFeatures,
    data: [],
    columns: [],
    state: { pagination },
    manualPagination: true,
    pageCount: Math.ceil(150 / pagination.pageSize),
    rowCount: 150,
    onPaginationChange: setPagination
  })
  return <TablePagination table={table} />
}

createRoot(document.getElementById('root')!).render(<Fixture />)
