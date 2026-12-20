import { useCallback, useEffect, useRef, useState } from 'react'
import { api } from './api'

export function useAgentGuard() {
  const [state, setState] = useState(null)
  const [events, setEvents] = useState([])
  const [connected, setConnected] = useState(false)
  const [error, setError] = useState(null)
  const timer = useRef(null)

  const refresh = useCallback(async () => {
    try {
      setState(await api.state())
    } catch (e) {
      setError(e.message)
    }
  }, [])

  const scheduleRefresh = useCallback(() => {
    clearTimeout(timer.current)
    timer.current = setTimeout(refresh, 120)
  }, [refresh])

  useEffect(() => {
    refresh()
    const es = new EventSource('/api/events')
    es.onopen = () => setConnected(true)
    es.onerror = () => setConnected(false)
    es.onmessage = (m) => {
      const e = JSON.parse(m.data)
      setEvents((prev) => {
        if (e.type === 'session_reset') return [e]
        if (prev.some((p) => p.seq === e.seq)) return prev
        return [...prev, e]
      })
      scheduleRefresh()
    }
    // keep outbox countdowns / delivery status fresh
    const poll = setInterval(refresh, 3000)
    return () => {
      es.close()
      clearInterval(poll)
      clearTimeout(timer.current)
    }
  }, [refresh, scheduleRefresh])

  const run = useCallback(
    async (fn) => {
      setError(null)
      try {
        const r = await fn()
        await refresh()
        return r
      } catch (e) {
        setError(e.message)
        throw e
      }
    },
    [refresh],
  )

  return { state, events, connected, error, setError, refresh, run }
}
