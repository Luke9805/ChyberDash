'use client'

import { useRouter } from 'next/navigation'
import { useEffect } from 'react'
import { getActiveScans } from '@/app/actions'

/** Ogni quanto rileggere i dati della pagina in sottofondo. */
const REFRESH_MS = 60_000
/** Tornando sulla scheda si aggiorna subito, ma non se i dati sono stati riletti da meno di così. */
const MIN_AGE_MS = 10_000

/**
 * Aggiorna in sottofondo i dati della pagina aperta: selezionare un host o un incident non li rilegge.
 * router.refresh() lascia visibile la pagina e conserva lo stato (filtri, moduli) mentre il backend risponde.
 */
export function AutoRefresh() {
  const router = useRouter()

  useEffect(() => {
    let cancelled = false
    let timer: number | undefined
    let last = Date.now()

    const schedule = (delay: number) => {
      window.clearTimeout(timer)
      timer = window.setTimeout(tick, delay)
    }
    const tick = async () => {
      // A scheda nascosta non si interroga il backend: si riparte da visibilitychange.
      if (document.hidden) return
      last = Date.now()
      schedule(REFRESH_MS)
      // Con il backend spento refresh() sostituirebbe la pagina con quella d'errore: si tengono i dati già visibili.
      const reachable = await getActiveScans().catch(() => null)
      if (reachable && !cancelled) router.refresh()
    }
    const onVisibility = () => {
      if (document.hidden) window.clearTimeout(timer)
      else if (Date.now() - last >= MIN_AGE_MS) tick()
      else schedule(REFRESH_MS)
    }

    schedule(REFRESH_MS)
    document.addEventListener('visibilitychange', onVisibility)
    return () => {
      cancelled = true
      window.clearTimeout(timer)
      document.removeEventListener('visibilitychange', onVisibility)
    }
  }, [router])

  return null
}
