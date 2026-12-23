import { useRef, useState, type FormEvent } from 'react'
import { Button } from '@/components/ui/button'
import { operationAuthorization } from '@/components/platform-verification'
import { getSessionId } from '@/lib/auth-session'

export function ReviewForm({
  session,
  scope,
  send,
  title,
  disabled,
  children
}: {
  session: string
  scope: string | ((fields: FormData) => Promise<string>)
  title: string
  disabled: boolean
  children: React.ReactNode
  send: (f: FormData, t: string) => Promise<void>
}) {
  const verification = operationAuthorization(session)
  const lock = useRef(false)
  const [pending, setPending] = useState(false),
    [error, setError] = useState('')
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    if (lock.current) return
    lock.current = true
    setPending(true)
    setError('')
    const form = e.currentTarget
    const f = new FormData(form)
    try {
      const token = await verification.authorize(typeof scope === 'string' ? scope : await scope(f))
      if (form.isConnected && session === getSessionId()) await send(f, token)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : '复验失败')
    } finally {
      form.reset()

      setPending(false)
      lock.current = false
    }
  }
  return (
    <form onSubmit={submit}>
      <fieldset disabled={disabled || pending} className="grid gap-3">
        {children}

        {error && <p role="alert">{error}</p>}
        <Button type="submit" disabled={!verification.ready}>
          {title}
        </Button>
      </fieldset>
    </form>
  )
}
