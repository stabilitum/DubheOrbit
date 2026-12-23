import { LoadingState } from '@/components/loading-state'
import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Button } from '@/components/ui/button'
import {
  Combobox,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxInput,
  ComboboxItem,
  ComboboxList
} from '@/components/ui/combobox'
import { Textarea } from '@/components/ui/textarea'
import { toast } from '@/components/ui/toast'
import type { InventoryDevice } from '@/lib/api/inventory'
import { silentOperationToken } from '@/lib/api/silent-operation'
import { getSessionId, getSessionSignal } from '@/lib/auth-session'
import { ApiError, http } from '@/lib/http'
import { OpTokenScopes } from '@/security/op-token-scopes'

type Owner = { id: string; username: string; departments: string[] }

export function DeviceOwnerTransfer({
  session,
  device,
  previousOwnerId,
  onChange
}: {
  session: string | null
  device: InventoryDevice
  previousOwnerId: string
  onChange: () => void
}) {
  const [open, setOpen] = useState(false)
  const [ownerId, setOwnerId] = useState('')
  const [reason, setReason] = useState('')
  const owners = useQuery({
    queryKey: ['device-transfer-owners', session, device.departmentId],
    queryFn: ({ signal }) => http.get<Owner[]>('/my-assets/device-owners', { signal, silent: true }),
    enabled: open && !!session,
    gcTime: 0,
    retry: false
  })
  const candidates =
    owners.data?.filter(owner => owner.id !== previousOwnerId && owner.departments.includes(device.departmentId)) ?? []
  const recipient = candidates.find(o => o.id === ownerId) ?? null
  const transfer = useMutation({
    retry: false,
    mutationFn: async () => {
      if (!recipient || !reason.trim()) throw new Error('请选择接收人并填写原因')
      const signal = getSessionSignal()
      const opToken = await silentOperationToken(OpTokenScopes.assetsDeviceUpdate, session, signal)
      return http.post(
        `/my-assets/devices/${encodeURIComponent(device.id)}/transfer`,
        {
          previousOwnerId,
          ownershipVersion: device.ownershipVersion,
          ownerId: recipient.id,
          reason: reason.trim(),
          opToken
        },
        { signal, silent: true }
      )
    },
    onSettled: (_, error) => {
      if (getSessionId() !== session) return
      if (error && !(error instanceof ApiError && error.status === 409)) return
      toast.add({ title: error ? '设备归属已变更，请重新核对' : '已转移设备负责人' })
      setOpen(false)
      onChange()
    }
  })
  if (!open) {
    return (
      <div className="px-4 pb-4">
        <Button
          variant="outline"
          onClick={() => {
            transfer.reset()
            setOwnerId('')
            setReason('')
            setOpen(true)
          }}
        >
          转移负责人
        </Button>
      </div>
    )
  }
  return (
    <fieldset className="grid gap-2 px-4 pb-4" disabled={transfer.isPending}>
      <legend className="mb-2 font-medium">同部门转移负责人</legend>
      <label htmlFor="device-transfer-recipient">接收人</label>
      <Combobox
        items={candidates}
        value={recipient}
        itemToStringLabel={owner => owner.username}
        onValueChange={owner => setOwnerId(owner?.id ?? '')}
        disabled={!owners.isSuccess || transfer.isPending}
      >
        <ComboboxInput id="device-transfer-recipient" placeholder="搜索接收人" showClear />
        <ComboboxContent>
          <ComboboxEmpty>没有匹配的接收人</ComboboxEmpty>
          <ComboboxList>
            {(owner: Owner) => (
              <ComboboxItem key={owner.id} value={owner}>
                {owner.username}
              </ComboboxItem>
            )}
          </ComboboxList>
        </ComboboxContent>
      </Combobox>
      {owners.isPending && <LoadingState label="正在读取接收人" />}
      {owners.isError && (
        <div role="alert" className="flex items-center gap-2">
          {owners.error.message}
          <Button size="sm" variant="outline" onClick={() => void owners.refetch()}>
            重试
          </Button>
        </div>
      )}
      <label htmlFor="device-transfer-reason">转移原因</label>
      <Textarea
        id="device-transfer-reason"
        value={reason}
        maxLength={256}
        onChange={event => setReason(event.target.value)}
      />
      {transfer.isError && <p role="alert">{transfer.error.message}</p>}
      <div className="flex justify-end gap-2">
        <Button variant="outline" onClick={() => setOpen(false)}>
          取消
        </Button>
        <Button
          disabled={!recipient || !reason.trim() || !owners.isSuccess || transfer.isPending}
          onClick={() => transfer.mutate()}
        >
          确认转移
        </Button>
      </div>
    </fieldset>
  )
}
