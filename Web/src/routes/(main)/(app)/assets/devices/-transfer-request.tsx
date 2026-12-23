import { LoadingState } from '@/components/loading-state'
import { useId, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { EntityDrawer } from '@/components/entity-drawer'
import { FilterSelect } from '@/components/filter-select'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { toast } from '@/components/ui/toast'
import { requestTransfer, transferOptions, type TransferTarget } from '@/lib/api/department-transfers'
import { getSessionId } from '@/lib/auth-session'
import { ApiError } from '@/lib/http'

export function TransferRequestDrawer({
  open,
  session,
  targets,
  close,
  saved,
  refresh
}: {
  open: boolean
  session: string | null
  targets: TransferTarget[]
  close: () => void
  saved: () => void
  refresh: () => void
}) {
  const reasonId = useId()
  const [department, setDepartment] = useState('')
  const [owner, setOwner] = useState('')
  const [reason, setReason] = useState('')
  const options = useQuery({
    queryKey: ['transfer-options', session],
    queryFn: ({ signal }) => transferOptions(signal),
    enabled: open && !!session,
    gcTime: 0,
    retry: false
  })
  const departments = (options.data?.departments ?? []).filter(d => !targets.some(t => t.departmentId === d.id))
  const owners = (options.data?.owners ?? []).filter(u => u.departments.includes(department))
  const eligible = options.isSuccess && departments.some(d => d.id === department) && owners.some(u => u.id === owner)
  const request = useMutation({
    retry: false,
    mutationFn: () => requestTransfer(session, targets, department, owner, reason),
    onSuccess: () => {
      if (session !== getSessionId()) return
      toast.add({ title: '跨部门转移工单已提交', type: 'success' })
      saved()
    },
    onError: error => {
      if (session === getSessionId() && error instanceof ApiError && (error.status === 403 || error.status === 409))
        refresh()
    }
  })
  const stale = request.error instanceof ApiError && (request.error.status === 403 || request.error.status === 409)
  return (
    <EntityDrawer open={open} title="申请跨部门转移" onClose={close} closeDisabled={request.isPending}>
      <form
        className="grid gap-4 overflow-y-auto p-4"
        onSubmit={e => {
          e.preventDefault()
          if (eligible && !stale && !request.isPending && reason.trim()) request.mutate()
        }}
      >
        <details>
          <summary>本次转移 {targets.length} 台设备</summary>
          <ul className="max-h-40 overflow-y-auto py-2 text-sm">
            {targets.map(t => (
              <li className="break-all" key={t.id}>
                {t.name} · {t.id} · 版本 {t.ownershipVersion}
              </li>
            ))}
          </ul>
        </details>
        {options.isPending && <LoadingState label="正在读取部门和接收人" />}
        {options.isError && (
          <div role="alert">
            {options.error.message}
            <Button type="button" variant="link" onClick={() => void options.refetch()}>
              重试
            </Button>
          </div>
        )}
        <fieldset disabled={!options.isSuccess || request.isPending || stale} className="grid gap-4">
          <FilterSelect
            label="目标部门"
            value={department}
            options={departments.map(d => ({ value: d.id, label: d.name }))}
            onValueChange={value => {
              setDepartment(value ?? '')
              setOwner('')
            }}
          />
          {options.isSuccess && departments.length === 0 && <p>当前范围内没有其他可接收部门。</p>}
          <FilterSelect
            label="新负责人"
            value={owner}
            options={owners.map(u => ({ value: u.id, label: u.username }))}
            onValueChange={value => setOwner(value ?? '')}
          />
          {department && !owners.length && <p>该部门没有可用的接收人。</p>}
          <div className="grid gap-2">
            <label htmlFor={reasonId}>转移原因</label>
            <Input id={reasonId} required maxLength={256} value={reason} onChange={e => setReason(e.target.value)} />
          </div>
        </fieldset>
        {request.isError && (
          <p role="alert">
            {request.error.message}
            {stale && '。请关闭并重新选择设备。'}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" disabled={request.isPending} onClick={close}>
            取消
          </Button>
          <Button type="submit" disabled={!eligible || !reason.trim() || stale || request.isPending}>
            提交工单
          </Button>
        </div>
      </form>
    </EntityDrawer>
  )
}
