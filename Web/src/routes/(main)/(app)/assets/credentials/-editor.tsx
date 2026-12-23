import { ChoiceField } from '@/components/choice-field'
import { useRef, useState } from 'react'
import { EntityDrawer, useDrawerExit } from '@/components/entity-drawer'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import {
  allowedModes,
  categories,
  credentialProtocols,
  modes,
  saveCredential,
  type Credential,
  type CredentialPatch,
  type CredentialScope
} from '@/lib/api/credentials'

export type Intent = { kind: 'create' | 'inspect' | 'bulk' | 'delete'; rows: Credential[] }
export function CredentialEditor({
  intent,
  session,
  scope,
  writable,
  deviceProtocols,
  close,
  saved
}: {
  intent: Intent
  session: string | null
  scope: CredentialScope
  writable: boolean
  deviceProtocols?: readonly string[]
  close: () => void
  saved: (ids: string[]) => void
}) {
  const { exitRef, afterExit } = useDrawerExit()
  const original = intent.kind === 'inspect' ? intent.rows[0] : undefined
  const create = intent.kind === 'create',
    bulk = intent.kind === 'bulk',
    deleting = intent.kind === 'delete'
  const remaining = intent.rows
  const [name, setName] = useState(original?.name ?? '')
  const [username, setUser] = useState(original?.username ?? '')
  const choices = deviceProtocols
    ? credentialProtocols.filter(p => deviceProtocols.includes(p.value))
    : credentialProtocols
  const initialProtocol = deviceProtocols?.find(value => choices.some(p => p.value === value)) ?? choices[0]?.value
  const [protocol, setProtocol] = useState(original?.protocol ?? (create ? (initialProtocol ?? '') : ''))
  const [mode, setMode] = useState(original?.authType ?? (create ? 'password' : ''))
  const [category, setCategory] = useState(
    original?.category ?? (create ? (scope === 'templates' ? 'account-template' : 'device-auth') : '')
  )
  const [description, setDescription] = useState(original?.description ?? '')
  const [password, setPassword] = useState(''),
    [privateKey, setPrivateKey] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [error, report] = useState(''),
    [busy, setBusy] = useState(false)
  const submitting = useRef(false)
  const title = deleting
    ? '删除确认'
    : bulk
      ? '批量编辑'
      : create
        ? scope === 'templates'
          ? '新增模板'
          : '新增凭据'
        : '属性'
  const clearSecrets = () => {
    setPassword('')
    setPrivateKey('')
    setFile(null)
  }
  const form = (
    <form
      className="grid gap-4 overflow-y-auto p-4"
      onSubmit={async e => {
        e.preventDefault()
        if (submitting.current || !writable) return
        submitting.current = true
        setBusy(true)
        report('')
        try {
          const patch: CredentialPatch = {}
          if (create && !choices.some(p => p.value === protocol)) throw new Error('请选择设备已配置的接入协议')
          if (!deleting) {
            if (!bulk) patch.name = name.trim()
            if (!bulk || username.trim()) patch.username = username.trim()
            if (!bulk || description.trim()) patch.description = description.trim()
            if (category) patch.category = category
            if (protocol) patch.protocol = protocol
            if (mode) patch.authType = mode
            if (
              bulk &&
              password &&
              !mode &&
              remaining.some(row => ['certificate', 'private_key'].includes(row.authType))
            )
              throw new Error('选中的凭据包含私钥或证书，请先明确选择认证方式')
            if (mode === 'certificate' && password && !file) throw new Error('修改证书口令时请同时选择证书文件')
            if (password) patch.password = password
            if (privateKey) patch.privateKey = privateKey
            if (file) {
              if (file.size > 49152 || !file.size) throw new Error('请选择不超过 48 KiB 的 PFX/P12 证书')
              patch.privateKey = btoa(String.fromCharCode(...new Uint8Array(await file.arrayBuffer())))
            }
            if (!Object.keys(patch).length) throw new Error('请填写要修改的属性')
            if (bulk && remaining.some(row => !allowedModes(protocol || row.protocol).includes(mode || row.authType)))
              throw new Error('所选记录的接入协议与认证方式不兼容')
          }
          if (create) {
            const result = await saveCredential('create', '', patch, session)
            if (!('id' in result) || !result.id) throw new Error('服务端未返回凭据编号')
            saved([result.id])
          } else {
            const ids = remaining.map(row => row.id)
            const [first, ...additional] = ids
            if (!first) throw new Error('请选择凭据')
            await saveCredential(deleting ? 'delete' : 'update', first, patch, session, additional)
            saved(ids)
          }
          afterExit(close)
        } catch (err) {
          report(err instanceof Error ? err.message : '提交失败')
        } finally {
          submitting.current = false
          setBusy(false)
        }
      }}
    >
      {deleting ? (
        <p>
          确认删除以下 {remaining.length} 项？{remaining.map(r => r.name).join('、')}
        </p>
      ) : (
        <fieldset
          disabled={!writable || busy}
          className="grid gap-3 [&_label]:grid [&_label]:gap-1 [&_select]:h-9 [&_select]:rounded-md [&_select]:border [&_select]:px-2"
        >
          {bulk && <p>已选 {remaining.length} 项。留空的字段保持原值。</p>}
          {!bulk && (
            <label>
              名称
              <Input value={name} onChange={e => setName(e.target.value)} required maxLength={255} />
            </label>
          )}
          {scope === 'accounts' && (
            <label>
              分类
              <ChoiceField
                value={category}
                onValueChange={value => setCategory(value)}
                aria-label="分类"
                options={[
                  ...(bulk ? [{ value: '', label: '保持原值' }] : []),
                  ...Object.entries(categories)
                    .filter(([k]) => k !== 'account-template')
                    .map(([k, v]) => ({ value: k, label: v }))
                ]}
              />
            </label>
          )}
          <label>
            接入协议
            <ChoiceField
              value={protocol}
              onValueChange={value => {
                setProtocol(value)
                if (mode && !allowedModes(value).includes(mode)) {
                  setMode(bulk ? '' : 'password')
                  clearSecrets()
                }
              }}
              aria-label="接入协议"
              options={[
                ...(bulk ? [{ value: '', label: '保持原值' }] : []),
                ...choices.map(p => ({ value: p.value, label: p.label }))
              ]}
            />
          </label>
          <label>
            认证方式
            <ChoiceField
              value={mode}
              onValueChange={value => {
                setMode(value)
                clearSecrets()
              }}
              aria-label="认证方式"
              options={[
                ...(bulk ? [{ value: '', label: '保持原值' }] : []),
                ...(protocol ? allowedModes(protocol) : Object.keys(modes)).map(m => ({ value: m, label: modes[m] }))
              ]}
            />
          </label>
          <label>
            账户名称
            <Input
              autoComplete="off"
              placeholder={mode === 'negotiate' ? 'DOMAIN\\用户名 或 用户名@域名' : undefined}
              value={username}
              onChange={e => setUser(e.target.value)}
              required={!bulk}
              maxLength={255}
            />
          </label>
          {writable && mode !== 'private_key' && (
            <label>
              {mode === 'certificate' ? '证书口令' : '密码'}
              <Input
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={e => setPassword(e.target.value)}
              />
            </label>
          )}
          {writable && mode === 'private_key' && (
            <label>
              SSH 私钥
              <textarea
                className="rounded-md border p-2"
                value={privateKey}
                onChange={e => setPrivateKey(e.target.value)}
                rows={4}
                required={create}
              />
            </label>
          )}
          {writable && mode === 'certificate' && (
            <label>
              证书文件
              <Input
                type="file"
                accept=".pfx,.p12"
                required={create || (original?.authType !== 'certificate' && !bulk)}
                onChange={e => setFile(e.target.files?.[0] ?? null)}
              />
            </label>
          )}
          <label>
            备注
            <Input value={description} onChange={e => setDescription(e.target.value)} maxLength={1000} />
          </label>
        </fieldset>
      )}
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
  return create || deleting ? (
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
  ) : (
    <EntityDrawer exitRef={exitRef} open onClose={close} title={title} closeDisabled={busy}>
      {form}
    </EntityDrawer>
  )
}
