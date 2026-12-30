'use client'

import { useRouter } from 'next/navigation'
import { useCallback, useEffect, useRef, useState } from 'react'
import { type Activity, getActivity, stopScan } from '@/app/actions'
import { formatDuration, PROFILE_LABEL } from '@/lib/format'
import type { ActiveScan } from '@/lib/types'
import { Icon } from './icon'
import { NiktoOutput } from './nikto-output'
import { PipelineStrip } from './ui'

/** Ogni quanto chiedere l'elenco al backend: più spesso mentre c'è qualcosa in corso. */
const ACTIVE_MS = 2000
const IDLE_MS = 10_000
/** Dopo la fine di una scansione il backend importa l'XML entro pochi secondi (WATCHER_INTERVAL_S = 5). */
const IMPORT_MS = 7000

const KIND_LABEL: Record<ActiveScan['kind'], string> = { periodica: 'Periodica', manuale: 'Manuale', nikto: 'Nikto' }

function detail(scan: ActiveScan, now: number): string {
  if (scan.stopping) return scan.kind === 'nikto' ? "Interruzione in corso… l'incident prosegue con CVE e IA" : 'Interruzione in corso…'
  if (scan.status === 'in coda') return 'In coda: parte appena lo scanner è libero'
  const elapsed = scan.startedAt ? formatDuration((now - Date.parse(scan.startedAt)) / 1000) : null
  return [scan.phase ?? 'Avvio', elapsed].filter(Boolean).join(' · ')
}

/**
 * Scansioni in corso e in coda, con avanzamento e pulsante per bloccarle, e incident in analisi con le fasi
 * rimaste (Nikto, CVE, LLM). Se non c'è nulla in corso non mostra nulla.
 * refreshKey: quando cambia (ad es. una nuova scansione manuale) l'elenco si aggiorna subito.
 */
export function ActiveScans({ refreshKey = '' }: { refreshKey?: string }) {
  const router = useRouter()
  const [{ scans, analyses, now }, setList] = useState<Activity & { now: number }>({ scans: [], analyses: [], now: 0 })
  const [stopping, setStopping] = useState<string[]>([])
  const [error, setError] = useState<string | null>(null)
  const runningIds = useRef<string[]>([])
  const analysisIds = useRef<string[]>([])
  const importTimer = useRef<number | undefined>(undefined)

  /** Restituisce tra quanti millisecondi richiedere l'elenco. */
  const load = useCallback(async (isCurrent: () => boolean): Promise<number> => {
    const result = await getActivity()
    if (!isCurrent() || !result) return IDLE_MS // backend non raggiungibile: resta l'ultimo elenco noto
    const active = new Set(result.scans.map((scan) => scan.id))
    if (runningIds.current.some((id) => !active.has(id))) {
      // Una scansione è finita: quando il backend l'ha importata si aggiornano i dati della pagina.
      window.clearTimeout(importTimer.current)
      importTimer.current = window.setTimeout(() => router.refresh(), IMPORT_MS)
    }
    const analyzing = new Set(result.analyses.map((item) => item.id))
    if (analysisIds.current.some((id) => !analyzing.has(id))) router.refresh() // analisi finita: il report è pronto
    analysisIds.current = [...analyzing]
    runningIds.current = result.scans.filter((scan) => scan.status === 'in corso').map((scan) => scan.id)
    setList({ ...result, now: Date.now() })
    setStopping((current) => current.filter((id) => active.has(id)))
    return result.scans.length || result.analyses.length ? ACTIVE_MS : IDLE_MS
  }, [router])

  useEffect(() => {
    let cancelled = false
    let timer: number | undefined
    const tick = async () => {
      window.clearTimeout(timer)
      // A scheda nascosta non si interroga il backend: si riparte da visibilitychange.
      if (document.hidden) return
      const delay = await load(() => !cancelled)
      if (cancelled) return
      window.clearTimeout(timer)
      timer = window.setTimeout(tick, delay)
    }
    tick()
    document.addEventListener('visibilitychange', tick)
    return () => {
      cancelled = true
      window.clearTimeout(timer)
      document.removeEventListener('visibilitychange', tick)
    }
  }, [load, refreshKey])

  useEffect(() => () => window.clearTimeout(importTimer.current), [])

  async function onStop(scan: ActiveScan) {
    setError(null)
    setStopping((current) => [...current, scan.id])
    const result = await stopScan(scan.id)
    if (!result.ok) {
      setError(result.error)
      setStopping((current) => current.filter((id) => id !== scan.id))
    }
    await load(() => true)
  }

  return (
    <>
    {(scans.length > 0 || error) && (
    <section className="active-scans" aria-label="Scansioni in corso">
      <p className="eyebrow">Scansioni in corso</p>
      {scans.map((scan) => {
        const running = scan.status === 'in corso'
        const isStopping = scan.stopping || stopping.includes(scan.id)
        const name = `${KIND_LABEL[scan.kind]} · ${scan.target}`
        const action = running ? 'Blocca' : 'Annulla'
        return (
          <div className="active-scan" key={scan.id}>
            <div className="active-scan-copy">
              <strong>{name}</strong>
              <small>{detail({ ...scan, stopping: isStopping }, now)}{scan.profile && ` · ${PROFILE_LABEL[scan.profile]}`}</small>
            </div>
            <span className="active-scan-percent">{running && scan.progress != null ? `${scan.progress}%` : '—'}</span>
            <button
              type="button"
              className="compare-button danger"
              onClick={() => onStop(scan)}
              disabled={isStopping}
              aria-label={`${action} la scansione ${name}`}
              title={scan.kind === 'nikto' ? "L'incident prosegue senza i rilievi di Nikto" : running ? 'I risultati parziali non vengono salvati' : undefined}
            >
              <Icon name="stop" size={15} /> {isStopping ? 'Interruzione…' : action}
            </button>
            <div
              className={`progress-bar ${running ? (scan.progress == null ? 'indeterminate' : '') : 'queued'}`}
              role="progressbar"
              aria-label={`Avanzamento della scansione ${name}`}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={scan.progress ?? undefined}
            >
              <i style={{ width: running && scan.progress != null ? `${scan.progress}%` : undefined }} />
            </div>
            {running && scan.kind === 'nikto' && <NiktoOutput scanId={scan.id} />}
          </div>
        )
      })}
      {error && <p className="command-hint error" role="alert">{error}</p>}
    </section>
    )}
    {analyses.length > 0 && (
      <section className="active-scans" aria-label="Incident in analisi">
        <p className="eyebrow">Incident in analisi</p>
        {analyses.map((item) => (
          <div className="analysis" key={item.id}>
            <strong>{item.id} · {item.title}{item.hostname && ` · ${item.hostname}`}</strong>
            <PipelineStrip run={item} />
          </div>
        ))}
      </section>
    )}
    </>
  )
}
