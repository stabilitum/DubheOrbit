import { FilterSelect } from '@/components/filter-select'
import { ChoiceField } from '@/components/choice-field'
import { useRef, useState } from 'react'
import { EntityDrawer, useDrawerExit } from '@/components/entity-drawer'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { appendCidrs, batchGroupPatch, writeAssetGroup, type AssetGroup, type GroupPatch } from '@/lib/api/asset-groups'
import { getSessionId } from '@/lib/auth-session'
import { CidrField, type Tags } from './-cidr-field'

export type GroupIntent =
  | { kind: 'create' }
  | { kind: 'inspect'; group: AssetGroup }
  | { kind: 'bulk' | 'delete'; names: string[] }
export function GroupEditor({
  groups,
  intent,
  writable,
  close,
  changed
}: {
  groups: AssetGroup[]
  intent: GroupIntent
  writable: boolean
  close: () => void
  changed: (names: string[]) => void
}) {
  const { exitRef, afterExit } = useDrawerExit()
  const original = intent.kind === 'inspect' ? intent.group : undefined
  const [department, setDepartment] = useState('')
  const [parent, setParent] = useState('')
  const [session] = useState(getSessionId)
  const [name, setName] = useState(original?.name ?? '')
  const [nets, setNets] = useState<Tags>({ values: original?.cidrs ?? [], draft: '' })
  const [remove, setRemove] = useState<Tags>({ values: [], draft: '' })
  const [auto, setAuto] = useState(
    original ? (original.autoAssign ? 'yes' : 'no') : intent.kind === 'create' ? 'no' : ''
  )
  const [description, describe] = useState(original?.description ?? '')
  const [remaining, setRemaining] = useState('names' in intent ? intent.names : [])
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const submitting = useRef(false)
  const bulk = intent.kind === 'bulk',
    deleting = intent.kind === 'delete'
  const title = deleting ? '确认删除分组' : bulk ? '批量编辑分组' : original ? '分组属性' : '新建分组'
  const form = (
    <form
      className="grid gap-4 overflow-y-auto p-4"
      onSubmit={async e => {
        e.preventDefault()
        if (submitting.current || !writable) return
        submitting.current = true
        setBusy(true)
        setError('')
        const completed: string[] = []
        try {
          const cidrs = appendCidrs(nets.values, nets.draft)
          const patch: GroupPatch = deleting
            ? {}
            : bulk
              ? batchGroupPatch(cidrs, appendCidrs(remove.values, remove.draft), description, auto)
              : {
                  ...(department && { departmentId: department }),
                  ...(parent && { parentGroupId: parent }),
                  cidrs,
                  description,
                  autoAssign: auto === 'yes',
                  ...(original && name.trim() !== original.name ? { target: name.trim() } : {})
                }
          if (intent.kind === 'create' && !cidrs.length) throw new Error('请至少填写一个 CIDR 网段')
          const names = bulk || deleting ? remaining : [original?.groupId ?? name.trim()]
          for (const key of names) {
            await writeAssetGroup(
              deleting ? 'delete' : intent.kind === 'create' ? 'create' : 'update',
              key,
              patch,
              session
            )
            completed.push(key)
          }
          afterExit(close)
        } catch (err) {
          if (session === getSessionId()) {
            setError(
              `${completed.length ? `已完成 ${completed.length} 项，其余未完成。` : ''}${(err as Error).message}`
            )
            setRemaining(previous => previous.filter(item => !completed.includes(item)))
          }
        } finally {
          if (completed.length && session === getSessionId()) changed(completed)
          submitting.current = false
          setBusy(false)
        }
      }}
    >
      <fieldset disabled={busy || !writable} className="grid min-w-0 gap-4">
        {(deleting || bulk) && (
          <p className="break-words">
            {deleting ? '将删除' : '将修改'} {remaining.length} 个分组：
            {remaining
              .map(id => {
                const group = groups.find(item => item.groupId === id)
                return group ? `${group.departmentPath} / ${group.groupName}` : '已失效分组'
              })
              .join('、')}
          </p>
        )}
        {!deleting && (
          <>
            {intent.kind === 'create' && (
              <>
                <FilterSelect
                  label="所属部门"
                  value={department}
                  options={[
                    { value: '', label: '本人所在部门' },
                    ...groups
                      .filter(group => group.isDefault)
                      .map(group => ({
                        value: group.departmentId,
                        label: group.departmentPath
                      }))
                  ]}
                  onValueChange={value => {
                    setDepartment(value ?? '')
                    setParent('')
                  }}
                />
                {department && (
                  <FilterSelect
                    label="上级分组"
                    value={parent}
                    options={[
                      { value: '', label: '无' },
                      ...groups
                        .filter(group => group.departmentId === department)
                        .map(group => ({
                          value: group.groupId,
                          label: group.groupName
                        }))
                    ]}
                    onValueChange={value => setParent(value ?? '')}
                  />
                )}
              </>
            )}
            {!bulk && (
              <label>
                分组名称
                <Input
                  required
                  maxLength={128}
                  disabled={original?.isDefault}
                  value={name}
                  onChange={e => setName(e.target.value)}
                />
              </label>
            )}
            <CidrField label={bulk ? '加入网段' : 'CIDR 网段'} value={nets} change={setNets} />
            {bulk && <CidrField label="移除网段" value={remove} change={setRemove} />}
            <label className="grid gap-1">
              自动纳入新资产
              <ChoiceField
                className="rounded-md border p-2"
                value={auto}
                onValueChange={value => setAuto(value)}
                aria-label="自动纳入新资产"
                options={[
                  ...(bulk ? [{ value: '', label: '保持不变' }] : []),
                  { value: 'yes', label: '启用' },
                  { value: 'no', label: '关闭' }
                ]}
              />
            </label>
            <label>
              备注
              <Input
                value={description}
                placeholder={bulk ? '留空保持不变' : ''}
                onChange={e => describe(e.target.value)}
              />
            </label>
          </>
        )}
      </fieldset>
      {error && (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      )}
      <div className="flex justify-end gap-2">
        <Button type="button" variant="outline" disabled={busy} onClick={() => afterExit(close)}>
          {writable ? '取消' : '关闭'}
        </Button>
        {writable && (
          <Button type="submit" disabled={busy} variant={deleting ? 'destructive' : 'default'}>
            {busy ? '正在提交…' : deleting ? '确认删除' : '保存'}
          </Button>
        )}
      </div>
    </form>
  )
  return original || bulk ? (
    <EntityDrawer exitRef={exitRef} open onClose={close} closeDisabled={busy} title={title}>
      {form}
    </EntityDrawer>
  ) : (
    <Dialog
      open
      onOpenChange={open => {
        if (!open && !busy) close()
      }}
    >
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
        </DialogHeader>
        {form}
      </DialogContent>
    </Dialog>
  )
}
