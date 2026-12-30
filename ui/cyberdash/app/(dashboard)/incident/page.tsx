import { Suspense } from 'react'
import { IncidentBrowser, type IncidentContext } from '@/components/incident-browser'
import { getHistory, getIncidents, getSettings } from '@/lib/api'

export default async function IncidentsPage() {
  const [incidents, history, settings] = await Promise.all([getIncidents(), getHistory(), getSettings()])

  // Per ogni incident: la variazione che lo ha generato e lo stato della pipeline.
  const context: Record<string, IncidentContext> = {}
  for (const incident of incidents) {
    const entry = history.find((item) => item.snapshot.id === incident.snapshotId)
    if (entry) context[incident.id] = { diff: entry.diff.hosts.find((host) => host.ip === incident.host) ?? null, pipeline: entry.pipeline }
  }

  return (
    // IncidentBrowser legge ?id= dall'URL: con Cache Components serve un confine Suspense.
    <Suspense fallback={<div className="loading-block">Caricamento incident…</div>}>
      <IncidentBrowser incidents={incidents} context={context} threshold={settings.notifyThreshold} />
    </Suspense>
  )
}
