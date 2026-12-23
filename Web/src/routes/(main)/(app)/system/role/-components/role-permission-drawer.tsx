import { useMemo, useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { KeyRound } from 'lucide-react'

import { EntityDrawer, useDrawerExit } from '@/components/entity-drawer'
import { FeatureAccessTree, type RoleFeatureAccess } from '@/components/feature-access-tree'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { DrawerFooter } from '@/components/ui/drawer'
import { Spinner } from '@/components/ui/spinner'
import { silentOperationToken } from '@/lib/api/silent-operation'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { OpTokenScopes } from '@/security/op-token-scopes'

export type GrantSnapshot = {
  id: string
  name: string
  grantRevision: number
  featureCodes: string[]
  featureAccess: RoleFeatureAccess[]
  delegableFeatureCodes: string[]
}

export function RolePermissionDrawer({
  role,
  session,
  onClose
}: {
  role: GrantSnapshot
  session: string | null
  onClose: () => void
}) {
  const { exitRef, afterExit } = useDrawerExit()
  const cache = useQueryClient()
  const [selected, setSelected] = useState(role.featureCodes)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const lock = useRef(false)
  const allowed = useMemo(() => new Set(role.delegableFeatureCodes), [role])
  async function save() {
    if (lock.current) return
    lock.current = true
    setBusy(true)
    setError('')
    try {
      const opToken = await silentOperationToken(OpTokenScopes.usageRoleWrite, session)
      if (session !== getSessionId()) throw new Error('登录身份已变更')
      await http.patch(`/usage/roles/${encodeURIComponent(role.id)}/features`, {
        revision: role.grantRevision,
        features: selected,
        opToken
      })
      if (session !== getSessionId()) return
      await Promise.all([
        cache.invalidateQueries({ queryKey: ['tenant-roles', session] }),
        cache.invalidateQueries({ queryKey: ['tenant-role-detail', session, role.id] })
      ])
      afterExit(onClose)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : '角色授权保存失败')
    } finally {
      lock.current = false
      setBusy(false)
    }
  }
  return (
    <EntityDrawer
      exitRef={exitRef}
      open
      onClose={onClose}
      title="分配功能权限"
      icon={<KeyRound className="size-4" />}
      badge={<Badge variant="secondary">{role.name}</Badge>}
      width={36}
      closeDisabled={busy}
    >
      <fieldset disabled={busy} className="flex min-h-0 flex-1 flex-col gap-3 p-4">
        <p className="text-sm text-muted-foreground">
          保存时会补齐所选功能的依赖。授权发生变化后，绑定用户需要重新登录。
        </p>
        <FeatureAccessTree
          features={role.featureAccess}
          emptyText="没有可分配的功能"
          selection={{
            allowed,
            selected,
            change: keys => setSelected(keys.map(String).filter(key => allowed.has(key)))
          }}
        />
        {error && <p role="alert">{error}</p>}
      </fieldset>
      <DrawerFooter>
        <Button variant="outline" disabled={busy} onClick={() => afterExit(onClose)}>
          取消
        </Button>
        <Button disabled={busy} onClick={() => void save()}>
          {busy && <Spinner />}
          保存授权
        </Button>
      </DrawerFooter>
    </EntityDrawer>
  )
}
