import { useEffect, useRef, useState } from 'react'
import { Download, Upload } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { exportDirectoryUsers, type UserFilters, type WorkbookScope } from '@/lib/api/user-workbook'
import { reportError } from '@/lib/http'
import { UserImportDrawer } from '@/routes/(main)/(app)/system/user/-components/user-import-drawer'

export function UserWorkbookActions({
  scope,
  canImport,
  filters
}: {
  scope: WorkbookScope
  canImport: boolean
  filters: UserFilters
}) {
  const [open, show] = useState(false)
  const [busy, setBusy] = useState(false)
  const active = useRef<AbortController | null>(null)
  useEffect(() => () => active.current?.abort(), [])
  async function download() {
    if (active.current) return
    const controller = new AbortController()
    active.current = controller
    setBusy(true)
    try {
      await exportDirectoryUsers(scope, controller.signal, filters)
    } catch (error) {
      if (!controller.signal.aborted) reportError(error, '导出失败')
    } finally {
      active.current = null
      setBusy(false)
    }
  }
  return (
    <>
      {canImport && (
        <Button size="icon" title="导入" aria-label="导入" variant="outline" onClick={() => show(true)}>
          <Upload />
        </Button>
      )}
      <Button
        size="icon"
        title="导出"
        aria-label="导出"
        variant="outline"
        disabled={busy}
        onClick={() => void download()}
      >
        <Download />
      </Button>
      {open && <UserImportDrawer scope={scope} open onClose={() => show(false)} />}
    </>
  )
}
