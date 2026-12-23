import { ChoiceField } from '@/components/choice-field'
import { useState, useRef, type FormEvent } from 'react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { EntityDrawer } from '@/components/entity-drawer'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { changeNode, nodeTypes, type NodeType, type PlatformNode } from '@/lib/api/platform-nodes'

export function NodeEditor({
  node,
  nodes,
  session,
  close,
  saved
}: {
  node?: PlatformNode
  nodes: PlatformNode[]
  session: string | null
  close: () => void
  saved: () => void
}) {
  const local = node?.id === 'node-local'
  const [type, setType] = useState<NodeType>(node?.type ?? 'virtual')
  const [relay, setRelay] = useState(node?.useRelay ?? false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const lock = useRef(false)
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    if (lock.current) return
    const form = new FormData(e.currentTarget)
    const text = (key: string) => String(form.get(key) ?? '').trim()
    const location = text('location')
    const useRelay = type === 'physical' && relay
    const data = {
      location,
      name: text('name'),
      type,
      host: type === 'virtual' ? '255.255.255.255' : text('host'),
      port: type === 'virtual' ? 784 : Number(text('port')),
      description: text('description'),
      useRelay,
      relayNodeId: useRelay ? text('relayNodeId') : ''
    }
    lock.current = true
    setBusy(true)
    setError('')
    try {
      await changeNode(
        session,
        node ? { kind: 'update', id: node.id, data: local ? { location } : data } : { kind: 'create', data }
      )
      saved()
    } catch (err) {
      setError(err instanceof Error ? err.message : '节点保存失败')
    } finally {
      lock.current = false
      setBusy(false)
    }
  }
  const body = (
    <form onSubmit={submit} className="grid min-h-0 gap-4 overflow-auto p-4">
      <label>
        节点名称
        <Input name="name" defaultValue={node?.name} maxLength={255} required disabled={local} />
      </label>
      <label>
        节点类型
        <ChoiceField
          className="block w-full rounded-md border p-2"
          value={type}
          disabled={!!node}
          onValueChange={value => {
            setType(value as NodeType)
            setRelay(false)
          }}
          aria-label="节点类型"
          options={Object.entries(nodeTypes).map(([id, name]) => ({ value: id, label: name }))}
        />
      </label>
      <div key={type} className="grid grid-cols-2 gap-3">
        <label>
          地址
          <Input
            name="host"
            defaultValue={type === 'virtual' ? '255.255.255.255' : node?.host}
            required
            disabled={local || type === 'virtual'}
          />
        </label>
        <label>
          端口
          <Input
            name="port"
            type="number"
            defaultValue={node?.port ?? 784}
            min={1}
            max={65535}
            required
            disabled={local || type === 'virtual'}
          />
        </label>
      </div>
      {!node && (
        <label>
          连接密钥
          {type === 'virtual' ? (
            <Input value="---LOCAL---" disabled />
          ) : (
            <Input
              key="key"
              autoComplete="off"
              placeholder="32 个十六进制字符"
              required
              pattern="[a-fA-F0-9]{32}"
              maxLength={32}
            />
          )}
        </label>
      )}
      {type === 'physical' && !local && (
        <div className="flex items-center gap-3">
          <label className="shrink-0">
            <input type="checkbox" checked={relay} onChange={e => setRelay(e.target.checked)} /> 使用中继
          </label>
          <ChoiceField
            aria-label="中继物理节点"
            name="relayNodeId"
            className="min-w-0 flex-1 rounded-md border p-2"
            required={relay}
            disabled={!relay}
            defaultValue={node?.relayNodeId ?? ''}
            options={[
              { value: '', label: '选择物理节点' },
              ...(nodes
                .filter(n => n.type === 'physical' && n.id !== node?.id)
                .map(n => ({ value: n.id, label: n.name })) ?? [])
            ]}
          />
        </div>
      )}
      <label>
        所在位置
        <Input name="location" maxLength={128} defaultValue={node?.location} />
      </label>
      <label>
        备注
        <Input name="description" maxLength={1000} disabled={local} defaultValue={node?.description} />
      </label>
      {error && <p role="alert">{error}</p>}
      <div className="flex justify-end gap-2">
        <Button type="button" variant="outline" disabled={busy} onClick={close}>
          取消
        </Button>
        {!node && (
          <Button type="button" variant="outline" disabled title="节点握手服务尚未开放">
            测试连接
          </Button>
        )}
        <Button disabled={busy} type="submit">
          保存
        </Button>
      </div>
    </form>
  )
  if (node)
    return (
      <EntityDrawer title="节点属性" open closeDisabled={busy} onClose={close}>
        {body}
      </EntityDrawer>
    )
  return (
    <Dialog
      open
      onOpenChange={open => {
        if (!open && !lock.current) close()
      }}
    >
      <DialogContent className="max-h-[85dvh] overflow-auto">
        <DialogHeader>
          <DialogTitle>新增节点</DialogTitle>
          <DialogDescription>登记平台节点。远端节点握手尚未开放，连接密钥仅作格式检查。</DialogDescription>
        </DialogHeader>
        {body}
      </DialogContent>
    </Dialog>
  )
}
