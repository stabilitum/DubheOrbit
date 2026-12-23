import { useEffect } from 'react'
import { KeyRound, ShieldAlert } from 'lucide-react'

import { CopyButton } from '@/components/copy-button'
import { SensitiveText } from '@/components/sensitive-text'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle
} from '@/components/ui/dialog'
import type { AppSecretResp } from '@/lib/api/app'
import { useAppDetail } from './use-app-detail'

interface AppSecretDialogProps {
  readonly name: string
  readonly issued: AppSecretResp
  readonly onClose: () => void
}

function SecretField({ label, value, isMaskable = false }: { label: string; value: string; isMaskable?: boolean }) {
  return (
    <div className="flex flex-col gap-1.5">
      <span className="text-xs font-medium text-muted-foreground">{label}</span>
      <div className="flex items-center gap-2 rounded-md border bg-muted/30 px-3 py-2">
        <SensitiveText
          value={value}
          type="password"
          defaultRevealed={!isMaskable}
          className="flex-1"
          textClassName="flex-1 text-sm break-all select-all whitespace-normal"
        />
        <CopyButton
          value={value}
          label={`复制 ${label}`}
          successMessage={`${label} 已复制到剪贴板`}
          size="icon-sm"
          className="size-7 shrink-0"
        />
      </div>
    </div>
  )
}

export function AppSecretDialog({ name, issued, onClose }: AppSecretDialogProps) {
  // 只复查公开属性；密钥只来自签发响应，不向查询缓存写入明文。
  const detail = useAppDetail(issued.id)
  const record = detail.data
  const invalid =
    detail.isError ||
    (detail.isFetchedAfterMount &&
      (record?.status !== 1 || record.accessKey !== issued.accessKey || record.issuance !== issued.issuance))
  useEffect(() => {
    if (invalid) onClose()
  }, [invalid, onClose])
  if (invalid || !detail.isFetchedAfterMount || !record) return null
  return (
    <Dialog open onOpenChange={nextOpen => !nextOpen && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <div className="flex items-center gap-2">
            <KeyRound className="size-4" />
            <DialogTitle>应用密钥</DialogTitle>
          </div>
          <DialogDescription>请保存应用「{name}」的新密钥。关闭后无法再次查看。</DialogDescription>
        </DialogHeader>

        <div className="flex flex-col gap-4 py-2">
          <SecretField label="Access Key (访问密钥)" value={issued.accessKey} />
          <SecretField label="Secret Key (私有密钥)" value={issued.secretKey} isMaskable />

          <Alert className="border-amber-500/30 bg-amber-500/10 text-xs text-amber-800 dark:text-amber-200">
            <ShieldAlert className="size-4 text-amber-600 dark:text-amber-400" />
            <AlertTitle>安全提示</AlertTitle>
            <AlertDescription className="text-amber-700/90 dark:text-amber-300/90">
              请将私有密钥存入受控的凭据库。密钥遗失时需重新轮换。
            </AlertDescription>
          </Alert>
        </div>

        <DialogFooter>
          <DialogClose render={<Button variant="outline" />}>关闭</DialogClose>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
