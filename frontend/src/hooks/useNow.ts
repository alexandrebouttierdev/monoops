import { useEffect, useState } from 'react'

/** Current time, updated on a timer: for the ages shown on screen. */
export function useNow(periodMilliseconds: number): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), periodMilliseconds)
    return () => window.clearInterval(timer)
  }, [periodMilliseconds])
  return now
}
