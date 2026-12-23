import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'

import { Switch } from '@/components/ui/switch'
import { getSessionId } from '@/lib/auth-session'
import { readSelfGrantPolicy, setSelfGrantPolicy } from '@/lib/api/inventory'
import { ConfigPanelHeader } from './config-panel-header'
import { ConfigPanelError, ConfigPanelSkeleton } from './config-panel-states'

export function TenantSelfGrantPolicy({ session }: { session: string | null }) {
  const client = useQueryClient()
  const key = ['tenant-self-grant-policy', session]
  const query = useQuery({ queryKey: key, enabled: !!session, queryFn: ({ signal }) => readSelfGrantPolicy(signal) })
  const [draft, setDraft] = useState<{ expected: boolean; enabled: boolean } | null>(null)
  const save = useMutation({
    mutationFn: ({ expected, enabled }: { expected: boolean; enabled: boolean }) =>
      setSelfGrantPolicy(session, expected, enabled),
    onSuccess: value => {
      if (session !== getSessionId()) return
      setDraft(null)
      client.setQueryData(key, value)
      void client.invalidateQueries({
        predicate: entry => entry.queryKey[1] === session && entry.queryKey[0] !== key[0]
      })
    },
    onError: () => {
      void query.refetch()
    },
    retry: false
  })
  if (query.isError) return <ConfigPanelError onRetry={() => void query.refetch()} />
  if (query.data === undefined) return <ConfigPanelSkeleton fields={1} />
  const reset = () => {
    if (query.data === undefined) return
    save.reset()
    setDraft({ expected: query.data, enabled: query.data })
  }
  return (
    <form
      className="grid gap-6"
      onSubmit={event => {
        event.preventDefault()
        if (draft && !save.isPending) save.mutate(draft)
      }}
    >
      <ConfigPanelHeader
        title="资产授权"
        description="允许本人范围成员使用另行获准的设备。设置在保存后立即生效。"
        canUpdate
        isEdit={draft !== null}
        isSubmitting={save.isPending}
        onEdit={reset}
        onResetForm={reset}
        onCancel={() => {
          save.reset()
          setDraft(null)
        }}
      />
      <label className="grid content-start gap-2 text-sm">
        允许本人范围的显式资产授权
        <Switch
          aria-label="允许本人范围的显式资产授权"
          checked={draft?.enabled ?? query.data}
          disabled={!draft || save.isPending}
          onCheckedChange={enabled => draft && setDraft({ ...draft, enabled })}
        />
      </label>
      {save.isError && (
        <p role="alert" className="text-destructive">
          {save.error.message}
        </p>
      )}
    </form>
  )
}
