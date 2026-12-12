import { Suspense } from 'react'
import { ScanWorkspace } from '@/components/scan-workspace'
import { getHistory, getHosts, getIncidents, getSnapshots } from '@/lib/api'

export default async function ScansPage() {
  const [hosts, snapshots, incidents, history] = await Promise.all([getHosts(), getSnapshots(), getIncidents(), getHistory()])
  return (
    // ScanWorkspace legge ?host= dall'URL: con Cache Components serve un confine Suspense.
    <Suspense fallback={<div className="loading-block">Caricamento scansioni…</div>}>
      <ScanWorkspace hosts={hosts} snapshots={snapshots} incidents={incidents} history={history} />
    </Suspense>
  )
}
