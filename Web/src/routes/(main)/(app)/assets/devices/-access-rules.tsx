import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { FilterSelect } from '@/components/filter-select'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { toast } from '@/components/ui/toast'
import { changeAssetRule, revokeCreatorGrant, type AssetRuleChange, type InventoryDevice } from '@/lib/api/inventory'

export function CreatorGrantRevocation({
  session,
  id,
  onChange
}: {
  session: string | null
  id: string
  onChange: () => void
}) {
  const [reason, setReason] = useState('')
  const revoke = useMutation({
    mutationFn: () => revokeCreatorGrant(session, id, reason),
    retry: false,
    onSuccess: changed => {
      toast.add({ title: changed ? '已撤销创建者读与连接授权' : '创建者授权已失效' })
      setReason('')
      onChange()
    }
  })
  return (
    <fieldset className="space-y-2 px-4 pb-4" disabled={revoke.isPending}>
      <legend className="font-medium">创建者访问权</legend>
      <Input
        aria-label="撤销原因"
        placeholder="撤销原因"
        value={reason}
        maxLength={256}
        onChange={e => setReason(e.target.value)}
      />
      <Button variant="outline" disabled={!reason.trim() || revoke.isPending} onClick={() => revoke.mutate()}>
        撤销创建者访问权
      </Button>
      {revoke.isError && <p role="alert">{revoke.error.message}</p>}
    </fieldset>
  )
}

export function DeviceAccessRules({
  session,
  device,
  canGrant,
  canDeny,
  onChange
}: {
  session: string | null
  device: InventoryDevice
  canGrant: boolean
  canDeny: boolean
  onChange: () => void
}) {
  const [effect, setEffect] = useState<'allow' | 'deny'>(canGrant ? 'allow' : 'deny')
  const [action, setAction] = useState<AssetRuleChange['action']>('read')
  const [kind, setKind] = useState<'device' | 'group'>('device')
  const [userId, setUserId] = useState('')
  const [reason, setReason] = useState('')
  const target = kind === 'device' ? device.id : device.groupId
  const change = useMutation({
    mutationFn: (remove: boolean) =>
      changeAssetRule(session, effect, { targetKind: kind, target, userId: userId.trim(), action, remove, reason }),
    retry: false,
    onSuccess: (changed, remove) => {
      toast.add({ title: changed ? (remove ? '已撤销规则' : '已保存规则') : '规则已处于目标状态' })
      onChange()
    }
  })
  const ready = !!userId.trim() && !!reason.trim() && !!target && !change.isPending
  return (
    <fieldset className="grid gap-2 px-4 pb-4" disabled={change.isPending}>
      <legend className="mb-2 font-medium">资产访问规则</legend>
      <FilterSelect
        label="对象"
        value={kind}
        options={[
          { value: 'device', label: device.name },
          { value: 'group', label: `分组 · ${device.groupName}` }
        ]}
        onValueChange={value => setKind(value === 'group' ? 'group' : 'device')}
      />
      <Input
        aria-label="成员 ID"
        placeholder="成员 ID"
        value={userId}
        maxLength={64}
        onChange={e => setUserId(e.target.value)}
      />
      <FilterSelect
        label="规则"
        value={effect}
        options={[
          ...(canGrant ? [{ value: 'allow', label: '允许' }] : []),
          ...(canDeny ? [{ value: 'deny', label: '拒绝' }] : [])
        ]}
        onValueChange={value => {
          setEffect(value === 'deny' ? 'deny' : 'allow')
          if (value !== 'deny' && action === 'manage') setAction('read')
        }}
      />
      <FilterSelect
        label="动作"
        value={action}
        options={[
          { value: 'read', label: '读取' },
          { value: 'connect', label: '连接' },
          ...(effect === 'deny' ? [{ value: 'manage', label: '管理' }] : [])
        ]}
        onValueChange={value => setAction(value === 'manage' || value === 'connect' ? value : 'read')}
      />
      <Input
        aria-label="变更原因"
        placeholder="变更原因"
        value={reason}
        maxLength={256}
        onChange={e => setReason(e.target.value)}
      />
      <div className="flex gap-2">
        <Button disabled={!ready} onClick={() => change.mutate(false)}>
          保存规则
        </Button>
        <Button variant="outline" disabled={!ready} onClick={() => change.mutate(true)}>
          撤销规则
        </Button>
      </div>
      {change.isError && <p role="alert">{change.error.message}</p>}
    </fieldset>
  )
}
