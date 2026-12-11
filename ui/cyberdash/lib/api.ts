// Layer di accesso ai dati usato dai Server Component.
// Oggi restituisce i dati dimostrativi di mock-data.ts; quando il backend Python
// esporrà le sue API basterà sostituire il corpo delle funzioni con una fetch, ad esempio:
//   const res = await fetch(`${process.env.CYBERDASH_API_URL}/incidents`)
//   return (await res.json()) as Incident[]
//
// Ogni funzione verifica prima la sessione (getSession): senza login non si leggono dati,
// anche se una pagina venisse richiesta senza passare dal Proxy.

import 'server-only'
import { getSession } from './auth'
import { diffSnapshots } from './diff'
import * as mock from './mock-data'
import { buildPipeline } from './pipeline'
import { maxSeverity } from './severity'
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

export async function getSettings(): Promise<Settings> {
  await getSession()
  return mock.settings
}

export async function getEngineStatus(): Promise<EngineStatus[]> {
  await getSession()
  return mock.engineStatus
}

/** Snapshot dal più recente al più vecchio. */
export async function getSnapshots(): Promise<Snapshot[]> {
  await getSession()
  return mock.snapshots
}

export async function getIncidents(): Promise<Incident[]> {
  await getSession()
  return mock.incidents
}

/** Stato corrente degli host, ricavato dall'ultimo snapshot. */
export async function getHosts(): Promise<HostOverview[]> {
  await getSession()
  const [latest] = mock.snapshots
  return mock.hosts.map((host) => {
    const scan = latest.hosts.find((item) => item.ip === host.ip)!
    const open = mock.incidents.filter((incident) => incident.host === host.ip && incident.status !== 'risolto')
    const lastSeen = mock.snapshots.find((snapshot) => snapshot.hosts.some((item) => item.ip === host.ip && item.status !== 'offline'))?.takenAt ?? latest.takenAt
    // Nmap rileva solo online/offline: "attenzione" indica un host raggiungibile con incident aperti.
    const status = scan.status === 'online' && open.length > 0 ? 'warning' : scan.status
    return { ...host, ...scan, status, lastSeen, openIncidents: open.length, maxSeverity: maxSeverity(open.map((incident) => incident.severity)) }
  })
}

/** Storico delle scansioni con il confronto rispetto allo snapshot precedente (RS-1.2, RS-1.3). */
export async function getHistory(): Promise<HistoryEntry[]> {
  await getSession()
  const settings = await getSettings()
  return mock.snapshots.map((snapshot, index) => {
    const previous = mock.snapshots[index + 1] ?? null
    const diff = diffSnapshots(previous, snapshot)
    const incident = mock.incidents.find((item) => item.snapshotId === snapshot.id)
    return { snapshot, diff, incident, pipeline: buildPipeline(snapshot, diff, incident, settings.notifyThreshold) }
  })
}
