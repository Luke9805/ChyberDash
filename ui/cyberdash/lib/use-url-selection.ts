'use client'

import { usePathname, useSearchParams } from 'next/navigation'
import { startTransition, useCallback, useOptimistic } from 'react'

/**
 * Selezione (host, incident) tenuta nell'URL, così i link la aprono direttamente.
 * I dati di tutti gli elementi sono già nella pagina: si cambia solo l'URL, senza richiederli al server.
 * useOptimistic mostra subito la scelta: useSearchParams si aggiorna in una transizione, che durante un
 * aggiornamento in sottofondo (AutoRefresh) aspetterebbe la risposta del backend.
 */
export function useUrlSelection(name: string): [string | null, (value: string) => void] {
  const pathname = usePathname()
  const [selected, setSelected] = useOptimistic(useSearchParams().get(name))
  const select = useCallback((value: string) => {
    startTransition(() => {
      setSelected(value)
      window.history.replaceState(null, '', `${pathname}?${name}=${encodeURIComponent(value)}`)
    })
  }, [name, pathname, setSelected])
  return [selected, select]
}
