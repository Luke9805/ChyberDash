// Layer di accesso ai dati usato dai Server Component: legge dal backend FastAPI.
// Ogni funzione verifica prima la sessione (getSession) e inoltra il token: senza login non si
// leggono dati, anche se una pagina venisse richiesta senza passare dal Proxy.
// React cache() evita di ripetere la stessa chiamata nella stessa richiesta (ad es. le impostazioni
// lette sia dal layout sia dalla pagina).

import 'server-only'
import { redirect } from 'next/navigation'
import { cache } from 'react'
import { getSession } from './auth'
import { backendFetch } from './backend'
import type { EngineStatus, HostOverview, Incident, PipelineRun, Settings, Snapshot, SnapshotDiff } from './types'

export type HistoryEntry = {
  snapshot: Snapshot
  diff: SnapshotDiff
  pipeline: PipelineRun
  /** L'incident più grave dello snapshot. */
  incident?: Incident
  /** Tutti gli incident dello snapshot (uno per host con servizi nuovi), forniti dal backend. */
  incidents?: Incident[]
}

/** Quanti snapshot caricare: bastano per lo storico recente e per i confronti tra scansioni di un host. */
const SNAPSHOT_LIMIT = 100

async function get<T>(path: string): Promise<T> {
  const { token } = await getSession()
  const response = await backendFetch(path, { token })
  if (response.status === 401) redirect('/login?scaduta=1')
  if (!response.ok) throw new Error(`Il backend ha risposto ${response.status} su GET ${path}.`)
  return (await response.json()) as T
}

export const getSettings = cache(() => get<Settings>('/settings'))

export const getEngineStatus = cache(() => get<EngineStatus[]>('/engine'))

/** Snapshot dal più recente al più vecchio. */
export const getSnapshots = cache(() => get<Snapshot[]>(`/snapshots?limit=${SNAPSHOT_LIMIT}`))

/** Incident completi (con il report dell'LLM), dal più recente. */
export const getIncidents = cache(() => get<Incident[]>('/incidents'))

/** Stato corrente degli host, dall'ultima scansione di ciascuno. */
export const getHosts = cache(() => get<HostOverview[]>('/hosts'))

/** Storico delle scansioni con il confronto rispetto allo snapshot precedente (RS-1.2, RS-1.3). */
export const getHistory = cache(() => get<HistoryEntry[]>(`/history?limit=${SNAPSHOT_LIMIT}`))
