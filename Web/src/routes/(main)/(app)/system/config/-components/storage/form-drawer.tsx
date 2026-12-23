import { ChoiceField } from '@/components/choice-field'
import { useRef, useState, type FormEvent } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { DeleteConfirmDialog } from '@/components/delete-confirm-dialog'
import { EntityDrawer } from '@/components/entity-drawer'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { getSessionId } from '@/lib/auth-session'
import { listNodes } from '@/lib/api/platform-nodes'
import {
  storageKinds,
  writeStorage,
  type StorageTarget,
  type StoragePolicy,
  type StorageConfiguration
} from '@/lib/api/platform-storage'

export type StorageSelection = { kind: 'target'; row?: StorageTarget } | { kind: 'policy'; row?: StoragePolicy }
const retained = [
  'export',
  'recording_raw',
  'recording_context',
  'recording_preview',
  'recording_export',
  'recording_checkpoint',
  'audit_command',
  'audit_clipboard',
  'audit_file_metadata'
]
const selectClass = 'block w-full rounded-md border bg-background p-2 text-sm'

export function StorageEditor({
  session,
  selection,
  config,
  close
}: {
  session: string | null
  selection: StorageSelection
  config: StorageConfiguration
  close: () => void
}) {
  const original = selection.row
  const target = selection.kind === 'target' ? selection.row : undefined
  const policy = selection.kind === 'policy' ? selection.row : undefined
  const [kind, setKind] = useState<StorageTarget['kind']>(target?.kind ?? 'S3')
  const [namespace, setNamespace] = useState(policy?.namespace ?? 'recording_raw')
  const [replicas, setReplicas] = useState<StoragePolicy['targets']>(
    policy?.targets ?? [{ targetName: 'local-encrypted', required: true, priority: 0 }]
  )
  const [format, setFormat] = useState('')
  const [dirty, setDirty] = useState(false)
  const [busy, setBusy] = useState(false)
  const lock = useRef(false)
  const [error, setError] = useState('')
  const client = useQueryClient()
  const local = kind === 'LOCAL'
  const backup = kind === 'BACKUP_NODE'
  const nodes = useQuery({
    queryKey: ['platform-storage-backup-nodes', session],
    enabled: !!session && selection.kind === 'target' && backup && !original,
    queryFn: ({ signal }) => listNodes(signal)
  })
  const protectedPolicy =
    ['avatar', 'site_logo'].includes(namespace) || ['avatar-default', 'site-logo-default'].includes(policy?.name ?? '')
  const requiredTarget =
    !!target && config.policies.some(p => p.targets.some(t => t.targetName === target.name && t.required))
  const title = `${original ? '' : '新增'}${selection.kind === 'target' ? '存储目标' : '副本策略'}${original ? '属性' : ''}`
  function dismiss() {
    if (!lock.current && (!dirty || window.confirm('放弃未保存的修改？'))) close()
  }
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (lock.current) return
    const data = new FormData(event.currentTarget)
    const text = (key: string) => String(data.get(key) ?? '').trim()
    const name = original?.name ?? text('name')
    setError('')
    lock.current = true
    setBusy(true)
    try {
      if (!original && (selection.kind === 'target' ? config.targets : config.policies).some(row => row.name === name))
        throw new Error('该标识已存在，请从列表打开属性')
      if (selection.kind === 'target') {
        await writeStorage(session, {
          path: 'targets',
          data: {
            name,
            kind,
            endpoint: local ? null : (target?.endpoint ?? text('endpoint')),
            basePath: target?.basePath ?? text('path'),
            credentialRef: local || backup ? null : text('ref') || null,
            enabled: local || (!backup && (requiredTarget || data.has('enabled')))
          }
        })
      } else {
        await writeStorage(session, {
          path: 'policies',
          data: {
            name,
            namespace,
            targets: replicas,
            retentionDays: retained.includes(namespace) && text('retention') ? Number(text('retention')) : null,
            maxRetries: Number(text('retries')),
            retryBaseSeconds: Number(text('seconds'))
          }
        })
      }
      if (session === getSessionId()) {
        void client.invalidateQueries({ queryKey: ['platform-storage', session] })
        close()
      }
    } catch (cause) {
      if (session === getSessionId()) setError(cause instanceof Error ? cause.message : '保存失败')
    } finally {
      lock.current = false
      setBusy(false)
    }
  }
  const form = (
    <form className="min-h-0 overflow-y-auto p-4" onChange={() => setDirty(true)} onSubmit={save}>
      <fieldset disabled={busy} className="grid gap-4">
        <label>
          标识
          <Input
            name="name"
            defaultValue={original?.name}
            readOnly={!!original}
            required
            maxLength={64}
            pattern="[a-z0-9_\-]+"
          />
        </label>
        {selection.kind === 'target' ? (
          <>
            <label>
              类型
              <ChoiceField
                className={selectClass}
                value={kind}
                disabled={!!target}
                onValueChange={value => setKind(value as StorageTarget['kind'])}
                aria-label="类型"
                options={storageKinds.map(k => ({ value: k, label: k }))}
              />
            </label>
            <div key={kind} className="grid gap-4">
              {!local &&
                (backup && !target ? (
                  <label>
                    备份节点
                    <ChoiceField
                      name="endpoint"
                      required
                      defaultValue=""
                      className={selectClass}
                      aria-label="备份节点"
                      options={[
                        { value: '', label: '请选择' },
                        ...(nodes.data
                          ?.filter(node => node.type === 'backup')
                          .map(node => ({ value: node.id, label: node.name })) ?? [])
                      ]}
                    />
                    {nodes.isError && <span role="alert">{nodes.error.message}</span>}
                  </label>
                ) : (
                  <label>
                    {backup ? '备份节点' : '端点'}
                    <Input
                      name="endpoint"
                      readOnly={!!target}
                      required
                      maxLength={512}
                      defaultValue={target?.endpoint ?? ''}
                      placeholder={kind === 'SFTP' ? 'sftp://主机' : 'https://主机'}
                    />
                  </label>
                ))}
              <label>
                {backup ? '存储库 ID' : '相对目录'}
                <Input
                  name="path"
                  defaultValue={target?.basePath ?? (backup ? '' : 'objects')}
                  readOnly={!!target}
                  maxLength={256}
                  required
                />
              </label>
              {!local && !backup && (
                <label>
                  执行器凭据引用
                  <Input
                    name="ref"
                    required={!target?.credentialConfigured}
                    autoComplete="off"
                    maxLength={64}
                    pattern="[A-Z0-9_]+"
                    placeholder={target?.credentialConfigured ? '留空保留现有引用' : '已在执行器配置的引用名'}
                  />
                </label>
              )}
              <label>
                <input
                  type="checkbox"
                  name="enabled"
                  defaultChecked={target?.enabled ?? !backup}
                  disabled={local || backup || requiredTarget}
                />{' '}
                启用目标
              </label>
              {backup && <p className="text-sm text-muted-foreground">备份节点可登记；执行器尚不支持向其复制。</p>}
            </div>
          </>
        ) : (
          <>
            <label>
              资源类别
              <ChoiceField
                className={selectClass}
                value={namespace}
                disabled={!!policy}
                onValueChange={value => setNamespace(value)}
                aria-label="资源类别"
                options={Array.from(
                  new Set([...retained, 'avatar', 'site_logo', ...config.policies.map(p => p.namespace)])
                ).map(n => ({ value: n, label: n }))}
              />
            </label>
            <label>
              保留天数
              <Input
                name="retention"
                type="number"
                min={1}
                max={36500}
                disabled={!retained.includes(namespace)}
                defaultValue={policy ? (policy.retentionDays ?? '') : 7}
                placeholder="留空表示长期保留"
              />
            </label>
            <label>
              最多重试次数
              <Input name="retries" type="number" required min={0} max={32} defaultValue={policy?.maxRetries ?? 8} />
            </label>
            <label>
              重试间隔（秒）
              <Input
                name="seconds"
                type="number"
                required
                min={1}
                max={3600}
                defaultValue={policy?.retryBaseSeconds ?? 30}
              />
            </label>
            {replicas.map(r => {
              const info = config.targets.find(t => t.name === r.targetName)
              const fixed = info?.kind === 'LOCAL'
              return (
                <fieldset key={r.targetName} className="grid gap-2 rounded-md border p-3">
                  <legend className="px-2">{r.targetName}</legend>
                  <label>
                    <input
                      type="checkbox"
                      checked={r.required}
                      disabled={fixed || !info?.enabled}
                      onChange={e =>
                        setReplicas(replicas.map(t => (t === r ? { ...t, required: e.target.checked } : t)))
                      }
                    />{' '}
                    必选副本
                  </label>
                  <label>
                    优先级
                    <Input
                      required
                      type="number"
                      min={0}
                      max={1000}
                      defaultValue={r.priority}
                      onChange={e =>
                        setReplicas(replicas.map(t => (t === r ? { ...t, priority: e.target.valueAsNumber } : t)))
                      }
                    />
                  </label>
                  <div className="flex gap-2">
                    <Button
                      variant="outline"
                      type="button"
                      disabled={fixed}
                      onClick={() => {
                        setDirty(true)
                        setReplicas(replicas.filter(t => t !== r))
                      }}
                    >
                      移除
                    </Button>
                    <Button
                      variant="destructive"
                      type="button"
                      disabled={!policy || dirty || protectedPolicy}
                      onClick={() => setFormat(r.targetName)}
                    >
                      格式化
                    </Button>
                  </div>
                </fieldset>
              )
            })}
            <label>
              添加副本目标
              <ChoiceField
                className={selectClass}
                value=""
                disabled={replicas.length >= 32}
                onValueChange={value => {
                  const t = config.targets.find(t => t.name === value)
                  if (t)
                    setReplicas([
                      ...replicas,
                      { targetName: t.name, required: t.kind === 'LOCAL', priority: replicas.length }
                    ])
                }}
                aria-label="添加副本目标"
                options={[
                  { value: '', label: '选择目标' },
                  ...config.targets
                    .filter(t => t.enabled && t.kind !== 'BACKUP_NODE' && !replicas.some(r => r.targetName === t.name))
                    .map(t => ({ value: t.name, label: t.name }))
                ]}
              />
            </label>
          </>
        )}
        {error && (
          <p role="alert" className="text-destructive">
            {error}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <Button variant="outline" type="button" onClick={dismiss}>
            取消
          </Button>
          <Button type="submit">保存</Button>
        </div>
      </fieldset>
    </form>
  )
  return (
    <>
      {original ? (
        <EntityDrawer open title={title} onClose={dismiss} closeDisabled={busy} width={40}>
          {form}
        </EntityDrawer>
      ) : (
        <Dialog
          open
          onOpenChange={open => {
            if (!open) dismiss()
          }}
        >
          <DialogContent className="max-h-[90dvh] overflow-auto">
            <DialogHeader>
              <DialogTitle>{title}</DialogTitle>
            </DialogHeader>
            {form}
          </DialogContent>
        </Dialog>
      )}
      {!!format && policy && (
        <DeleteConfirmDialog
          open
          onClose={() => setFormat('')}
          title="格式化副本"
          description={`将策略 ${policy.name} 在 ${format} 上的现有副本加入删除队列，无法撤销。`}
          confirmLabel="确认格式化"
          pendingLabel="提交中"
          successMessage="格式化请求已提交"
          errorMessage="格式化请求失败"
          action={() =>
            writeStorage(session, { path: 'replicas/format', data: { policy: policy.name, target: format } })
          }
        />
      )}
    </>
  )
}
