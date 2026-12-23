import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { Button } from '@/components/ui/button'
import { Textarea } from '@/components/ui/textarea'
import { Input } from '@/components/ui/input'
import { EntityDrawer } from '@/components/entity-drawer'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { silentOperationToken } from '@/lib/api/silent-operation'
import { OpTokenScopes } from '@/security/op-token-scopes'
import { toast } from '@/components/ui/toast'

export function DeviceImport({ customer, onSaved }: { customer?: string; onSaved?: () => void }) {
  const session = getSessionId()
  const [open, show] = useState(false)
  const [source, setSource] = useState('')
  const [error, report] = useState('')
  const title = customer ? '代建设备' : '批量导入设备'
  const example = JSON.stringify(
    [
      {
        name: '文件服务器',
        address: '192.0.2.10',
        platform: 'Windows',
        protocol: 'rdp',
        ...(customer ? { departmentId: '目标部门ID', ownerId: '目标成员ID' } : { credentialId: '本租户凭据ID' }),
        coOwnerIds: []
      }
    ],
    null,
    2
  )
  const save = useMutation({
    mutationFn: async () => {
      const rows: unknown = JSON.parse(source)
      if (!Array.isArray(rows) || rows.length < 1 || rows.length > 100)
        throw new Error('请输入含 1 至 100 台设备的 JSON 数组')
      const opToken = await silentOperationToken(OpTokenScopes.assetsDeviceCreate, session)
      const endpoint = customer
        ? `/tenant/customers/${encodeURIComponent(customer)}/devices`
        : '/my-assets/devices/import'
      return http.post<number>(endpoint, { rows, opToken }, { silent: true })
    },
    retry: false,
    onSuccess: count => {
      if (session !== getSessionId()) return
      show(false)
      onSaved?.()
      toast.add({ title: `已登记 ${count} 台设备`, type: 'success' })
    }
  })
  return (
    <>
      <Button
        variant="outline"
        size="sm"
        onClick={() => {
          setSource('')
          report('')
          save.reset()
          show(true)
        }}
      >
        {title}
      </Button>
      <EntityDrawer
        open={open}
        title={customer ? `为 ${customer} 代建设备` : title}
        onClose={() => show(false)}
        closeDisabled={save.isPending}
      >
        <div className="grid gap-4 p-4">
          <p className="text-sm text-muted-foreground">
            {customer
              ? '填写目标部门 ID 和负责人 ID。需要凭据的设备由客户绑定后开放连接。'
              : '可指定 departmentId、ownerId。缺省时使用本人的部门与身份。'}
            每批最多 100 台，每台最多 16 名协管。SSH 设备需提供 sshHostKeyLine。
          </p>
          <Button variant="outline" disabled={save.isPending} onClick={() => setSource(example)}>
            载入 JSON 模板
          </Button>
          <Input
            aria-label="设备 JSON 文件"
            type="file"
            accept=".json,application/json"
            disabled={save.isPending}
            onChange={async event => {
              const file = event.target.files?.[0]
              if (!file) return
              if (file.size > 500_000) {
                report('文件最多 500 KB')
                return
              }
              try {
                setSource(await file.text())
                report('')
              } catch {
                report('读取文件失败')
              }
            }}
          />
          <Textarea
            aria-label="设备 JSON"
            className="h-72 font-mono"
            placeholder={example}
            value={source}
            onChange={event => {
              setSource(event.target.value)
              report('')
            }}
            disabled={save.isPending}
          />
          {(error || save.isError) && <p role="alert">{error || save.error?.message}</p>}
          <Button disabled={!source.trim() || save.isPending || !!error} onClick={() => save.mutate()}>
            提交设备
          </Button>
        </div>
      </EntityDrawer>
    </>
  )
}
