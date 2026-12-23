import { useRef, useState, type FormEvent } from 'react'
import { EntityDrawer, useDrawerExit } from '@/components/entity-drawer'
import { MonitoringFields } from '@/components/monitoring-fields'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { getSessionSignal } from '@/lib/auth-session'
import { saveDeviceMonitoring, type readDeviceMonitoring } from '@/lib/api/device-wizard'

type Config = Awaited<ReturnType<typeof readDeviceMonitoring>>
export function MonitoringEditor({
  initial,
  id,
  session,
  close
}: {
  initial: Config
  id: string
  session: string | null
  close: () => void
}) {
  const { exitRef, afterExit } = useDrawerExit()
  const [draft, change] = useState(initial.draft)
  const [busy, setBusy] = useState(false)
  const [error, report] = useState('')
  const pending = useRef(false)
  const title = initial.createdAt ? '编辑监控配置' : '新增监控配置'
  async function submit(e: FormEvent) {
    e.preventDefault()
    if (pending.current) return
    pending.current = true
    setBusy(true)
    report('')
    try {
      await saveDeviceMonitoring(id, draft, initial.revision, session, getSessionSignal())
      afterExit(close)
    } catch (reason) {
      report(reason instanceof Error ? reason.message : '未确认保存，请重新核对')
    } finally {
      pending.current = false
      setBusy(false)
    }
  }
  const form = (
    <form className="grid gap-4 overflow-y-auto p-4" onSubmit={submit}>
      <fieldset disabled={busy}>
        <MonitoringFields value={draft} change={change} />
      </fieldset>
      {error && <p role="alert">{error}</p>}
      <div className="flex justify-end gap-2">
        <Button type="button" variant="outline" disabled={busy} onClick={() => afterExit(close)}>
          取消
        </Button>
        <Button type="submit" disabled={busy}>
          保存监控配置
        </Button>
      </div>
    </form>
  )
  return initial.createdAt ? (
    <EntityDrawer
      exitRef={exitRef}
      open
      title={title}
      onClose={close}
      closeDisabled={busy}
      canClose={() => !pending.current}
    >
      {form}
    </EntityDrawer>
  ) : (
    <Dialog
      open
      onOpenChange={open => {
        if (!open && !pending.current) close()
      }}
    >
      <DialogContent className="max-h-[85dvh] overflow-y-auto sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
        </DialogHeader>
        {form}
      </DialogContent>
    </Dialog>
  )
}
