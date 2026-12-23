import { useCallback, useRef, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Slider } from '@/components/ui/slider'

/** 在浏览器内处理原图，仅把用户确认的方形区域交给上传方。 */
export function AvatarCrop({
  source,
  close,
  upload
}: {
  source: File
  close: () => void
  upload: (file: File) => Promise<void>
}) {
  const image = useRef<HTMLImageElement>(null)
  const active = useRef(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [[width, height], setDimensions] = useState([0, 0])
  const [size, setSize] = useState(100)
  const [x, setX] = useState(50)
  const [y, setY] = useState(50)
  const attachImage = useCallback(
    (node: HTMLImageElement | null) => {
      if (!node) return
      const url = URL.createObjectURL(source)
      image.current = node
      node.src = url
      return () => {
        image.current = null
        URL.revokeObjectURL(url)
      }
    },
    [source]
  )
  const side = (Math.min(width, height) * size) / 100
  const left = ((width - side) * x) / 100
  const top = ((height - side) * y) / 100
  function point(event: React.PointerEvent<HTMLImageElement>) {
    if (!side || active.current || !(event.buttons & 1)) return
    const box = event.currentTarget.getBoundingClientRect()
    const position = (p: number, length: number) =>
      length === side ? 50 : Math.min(100, Math.max(0, ((p * length - side / 2) * 100) / (length - side)))
    setX(position((event.clientX - box.left) / box.width, width))
    setY(position((event.clientY - box.top) / box.height, height))
  }
  async function confirm() {
    const img = image.current
    if (!img || !side || active.current) return
    active.current = true
    setBusy(true)
    setError('')
    try {
      const canvas = document.createElement('canvas')
      const ctx = canvas.getContext('2d')
      if (!ctx) throw new Error('浏览器无法处理图片')
      for (let n = Math.max(1, Math.min(1024, Math.round(side))); n >= 1; n = Math.floor(n * 0.75)) {
        canvas.width = canvas.height = n
        ctx.fillStyle = '#fff'
        ctx.fillRect(0, 0, n, n)
        ctx.imageSmoothingQuality = 'high'
        ctx.drawImage(img, left, top, side, side, 0, 0, n, n)
        for (const quality of [0.94, 0.88, 0.8, 0.7]) {
          const blob = await new Promise<Blob | null>(resolve => canvas.toBlob(resolve, 'image/jpeg', quality))
          if (!blob) throw new Error('图片压缩失败')
          if (blob.size && blob.size <= 1024 * 1024) {
            await upload(new File([blob], 'avatar.jpg', { type: 'image/jpeg' }))
            close()
            return
          }
        }
        if (n <= 128) break
      }
      throw new Error('无法将头像压缩至 1 MiB')
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : '图片处理失败')
    } finally {
      active.current = false
      setBusy(false)
    }
  }
  return (
    <Dialog
      open
      onOpenChange={open => {
        if (!open && !active.current) close()
      }}
    >
      <DialogContent className="max-h-[90dvh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>裁剪头像</DialogTitle>
        </DialogHeader>
        <div className="flex justify-center overflow-hidden rounded bg-muted">
          <div className="relative max-w-full">
            <img
              ref={attachImage}
              alt="头像原图"
              draggable={false}
              className="block max-h-[40dvh] max-w-full touch-none object-contain select-none"
              onPointerDown={point}
              onPointerMove={point}
              onError={() => setError('无法读取图片')}
              onLoad={event => {
                const img = event.currentTarget
                if (img.naturalWidth * img.naturalHeight > 40_000_000) {
                  setError('请选择不超过 4000 万像素的图片')
                  return
                }
                setDimensions([img.naturalWidth, img.naturalHeight])
              }}
            />
            {!!side && (
              <div
                className="pointer-events-none absolute border-2 border-white outline outline-primary"
                style={{
                  left: `${(left / width) * 100}%`,
                  top: `${(top / height) * 100}%`,
                  width: `${(side / width) * 100}%`,
                  height: `${(side / height) * 100}%`
                }}
              />
            )}
          </div>
        </div>
        {(
          [
            ['裁剪范围', size, setSize, 10],
            ['水平位置', x, setX, 0],
            ['垂直位置', y, setY, 0]
          ] as const
        ).map(([label, value, change, min]) => (
          <div key={label} className="flex items-center gap-4">
            <span className="shrink-0 text-sm">{label}</span>
            <Slider
              aria-label={label}
              value={[value]}
              min={min}
              max={100}
              disabled={!side || busy}
              onValueChange={next => change(Array.isArray(next) ? next[0] : next)}
            />
          </div>
        ))}
        {error && (
          <p className="text-destructive" role="alert">
            {error}
          </p>
        )}
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={close}>
            取消
          </Button>
          <Button disabled={!side || busy} onClick={() => void confirm()}>
            确定并上传
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
