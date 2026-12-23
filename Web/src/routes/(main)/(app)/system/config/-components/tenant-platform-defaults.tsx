import { ChoiceField } from '@/components/choice-field'
import { useRef, useState, type FormEvent } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'

import { QueryState } from '@/components/query-state'
import { Button } from '@/components/ui/button'
import { systemCards } from '@/lib/api/device-wizard'
import { listPlatforms, setPreferredPlatform } from '@/lib/api/platforms'
import { getSessionId } from '@/lib/auth-session'
import { ConfigPanelSkeleton } from './config-panel-states'

type Props = { session: string | null; writable: boolean }
type Selection = { type: string; label: string; previous: string | null }

export function TenantPlatformDefaults({ session, writable }: Props) {
  const client = useQueryClient()
  const query = useQuery({
    queryKey: ['device-platforms', session],
    enabled: !!session,
    queryFn: ({ signal }) => listPlatforms(signal)
  })
  const [edit, open] = useState<Selection | null>(null)
  const [error, report] = useState('')
  const [busy, setBusy] = useState(false)
  const saving = useRef(false)
  const presets = query.data ?? []
  const systems = new Map<string, string>()
  for (const { type, label } of systemCards(presets)) {
    systems.set(type, systems.has(type) ? `${systems.get(type)} / ${label}` : label)
  }
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!edit || saving.current || !writable) return
    const next = String(new FormData(event.currentTarget).get('preferred') ?? '') || null
    saving.current = true
    setBusy(true)
    report('')
    try {
      await setPreferredPlatform(edit.type, edit.previous, next, session)
      if (session !== getSessionId()) return
      open(null)
      await client.invalidateQueries({ queryKey: ['device-wizard', session] })
    } catch (cause) {
      if (session === getSessionId()) report(cause instanceof Error ? cause.message : '保存失败')
    } finally {
      if (session === getSessionId()) await query.refetch()
      saving.current = false
      setBusy(false)
    }
  }
  return (
    <section className="space-y-4 rounded-lg border p-4" aria-label="设备默认选型">
      <h2 className="font-semibold">设备默认选型</h2>
      <p className="text-sm text-muted-foreground">
        选择系统后，新建设备将预选下列连接选型，仍可在向导中更换。已有设备不受影响。
      </p>
      {query.isError ? (
        <QueryState state="error" title={query.error.message} onRetry={() => void query.refetch()} />
      ) : query.isPending ? (
        <ConfigPanelSkeleton fields={3} />
      ) : systems.size === 0 ? (
        <QueryState state="empty" title="当前租户没有可用的连接选型。" />
      ) : (
        <dl className="divide-y">
          {Array.from(systems, ([type, label]) => {
            const preferred = presets.find(p => p.defaults.systemType === type && p.preferred)?.name ?? null
            return (
              <div key={type} className="flex flex-wrap items-center gap-3 py-3">
                <dt className="min-w-32 text-muted-foreground">{label}</dt>
                <dd className="flex-1 break-all">{preferred ?? '自动选择'}</dd>
                {writable && (
                  <Button
                    variant="outline"
                    aria-label={`编辑 ${label} 默认选型`}
                    onClick={() => {
                      report('')
                      open({ type, label, previous: preferred })
                    }}
                  >
                    编辑
                  </Button>
                )}
              </div>
            )
          })}
        </dl>
      )}
      {edit && writable && (
        <form aria-label={`编辑 ${edit.label} 默认选型`} className="grid max-w-xl gap-4 border-t pt-4" onSubmit={save}>
          <label className="grid gap-1">
            连接选型
            <ChoiceField
              name="preferred"
              defaultValue={edit.previous ?? ''}
              disabled={busy}
              aria-label="连接选型"
              options={[
                { value: '', label: '自动选择' },
                ...presets.filter(p => p.defaults.systemType === edit.type).map(p => ({ value: p.name, label: p.name }))
              ]}
            />
          </label>
          {error && <p role="alert">{error}</p>}
          <div className="flex gap-2">
            <Button type="button" variant="outline" disabled={busy} onClick={() => open(null)}>
              取消
            </Button>
            <Button type="submit" disabled={busy}>
              保存
            </Button>
          </div>
        </form>
      )}
    </section>
  )
}
