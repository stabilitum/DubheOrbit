type SaveHandle = { createWritable: () => Promise<WritableStream<Uint8Array>> }
type SaveWindow = Window & { showSaveFilePicker?: (options: { suggestedName: string }) => Promise<SaveHandle> }

export const canSaveRecordingFile = () => typeof window !== 'undefined' && !!(window as SaveWindow).showSaveFilePicker

/** 从点击事件直接选择文件；授权、读取成功前不会写入所选目标。 */
export function chooseRecordingFile(suggestedName: string) {
  const picker = window as SaveWindow
  if (!picker.showSaveFilePicker) throw new Error('流式保存需要支持文件选择器的浏览器，请使用新版 Chrome 或 Edge')
  return picker.showSaveFilePicker({ suggestedName })
}

/** 仅在正文完整结束时提交本地写入；源错误、长度不符或撤权均会中止目标流。 */
export async function writeRecordingFile(
  source: ReadableStream<Uint8Array>,
  file: SaveHandle,
  signal: AbortSignal,
  expectedBytes?: number
) {
  signal.throwIfAborted()
  const target = await file.createWritable()
  let size = 0
  if (expectedBytes !== undefined) {
    source = source.pipeThrough(
      new TransformStream<Uint8Array, Uint8Array>({
        transform(chunk, controller) {
          size += chunk.byteLength
          if (size > expectedBytes) throw new Error('文件超过声明大小')
          controller.enqueue(chunk)
        },
        flush() {
          if (size !== expectedBytes) throw new Error('文件不完整')
        }
      })
    )
  }
  await source.pipeTo(target, { signal })
}
