import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'

import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { operationAuthorization } from '@/components/platform-verification'
import { getSessionId, getSessionSignal } from '@/lib/auth-session'
import { http } from '@/lib/http'

interface Session {
  id: string
  userId: string
  deviceId: string
  protocol: string
  state: string
  createdAt: number
}

export function SupervisedSessions({ session }: { session: string | null }) {
  const [pages, setPages] = useState<string[]>([])
  const [selected, select] = useState('')
  const [reason, setReason] = useState('')
  const after = pages.at(-1)
  const path = '/remote/supervised-sessions'
  const query = useQuery({
    queryKey: ['supervised-sessions', session, after],
    queryFn: ({ signal }) => http.get<Session[]>(path, { query: { after }, signal, silent: true }),
    enabled: !!session,
    gcTime: 0,
    retry: false
  })
  const terminate = useMutation({
    retry: false,
    mutationFn: async () => {
      const signal = getSessionSignal()
      const opToken = await operationAuthorization(session).authorize(`remote.session.terminate:${selected}`, signal)
      await http.post(
        `${path}/${encodeURIComponent(selected)}/terminate`,
        { reason: reason.trim(), opToken },
        { signal }
      )
    },
    onSuccess: () => {
      if (session !== getSessionId()) return
      select('')
      setReason('')
      void query.refetch()
    }
  })
  return (
    <div className="grid gap-3">
      <Button variant="outline" className="justify-self-start" onClick={() => void query.refetch()}>
        刷新会话
      </Button>
      {query.isError && <p role="alert">{query.error.message}</p>}
      {query.isSuccess && !query.data.length && <p>没有活动会话</p>}
      {query.data?.map(item => (
        <section key={item.id} className="grid gap-2 rounded-md border p-3">
          <p>
            {item.userId} · {item.deviceId} · {item.protocol} · {item.state}
          </p>
          <p>建立于 {new Date(item.createdAt).toLocaleString()}</p>
          {selected === item.id ? (
            <form
              className="flex gap-2"
              onSubmit={e => {
                e.preventDefault()
                terminate.mutate()
              }}
            >
              <Input
                aria-label="终止原因"
                required
                maxLength={200}
                value={reason}
                onChange={e => setReason(e.target.value)}
              />
              <Button type="submit" disabled={!reason.trim() || terminate.isPending}>
                确认终止
              </Button>
              <Button type="button" variant="outline" disabled={terminate.isPending} onClick={() => select('')}>
                取消
              </Button>
            </form>
          ) : (
            <Button
              variant="outline"
              disabled={terminate.isPending}
              onClick={() => {
                select(item.id)
                setReason('')
                terminate.reset()
              }}
            >
              终止会话
            </Button>
          )}
        </section>
      ))}
      {terminate.isError && <p role="alert">{terminate.error.message}</p>}
      <div className="flex gap-2">
        <Button
          variant="outline"
          disabled={!pages.length || terminate.isPending}
          onClick={() => setPages(pages.slice(0, -1))}
        >
          上一页
        </Button>
        <Button
          variant="outline"
          disabled={query.data?.length !== 25 || terminate.isPending}
          onClick={() => {
            const last = query.data?.at(-1)
            if (last) setPages([...pages, last.id])
          }}
        >
          下一页
        </Button>
      </div>
    </div>
  )
}
