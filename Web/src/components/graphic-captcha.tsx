import { Loader2, RefreshCw } from 'lucide-react'
import { Button } from '@/components/ui/button'

type Props = { img?: string; isExpired: boolean; isLoading: boolean; onRefresh: () => void }

/** 每次刷新均替换服务端挑战，过期图片不再接受输入。 */
export function GraphicCaptcha({ img, isLoading, isExpired, onRefresh }: Props) {
  return (
    <Button
      type="button"
      variant="outline"
      aria-label="刷新验证码"
      title="点击更换验证码"
      disabled={isLoading}
      onClick={onRefresh}
      className="h-9 w-28 shrink-0 overflow-hidden p-0"
    >
      {isLoading ? (
        <Loader2 className="animate-spin" />
      ) : img && !isExpired ? (
        <img src={img} alt="验证码" className="size-full object-contain" />
      ) : (
        <>
          <RefreshCw />
          {isExpired ? '已过期' : '重新获取'}
        </>
      )}
    </Button>
  )
}
