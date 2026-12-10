import { Suspense } from 'react'
import { ScanWorkspace } from '@/components/scan-workspace'
import { getHosts, getIncidents, getSnapshots } from '@/lib/api'

export default async function ScansPage() {
  const [hosts, snapshots, incidents] = await Promise.all([getHosts(), getSnapshots(), getIncidents()])
  return (
    // ScanWorkspace legge ?host= dall'URL: con Cache Components serve un confine Suspense.
    <Suspense fallback={<div className="loading-block">Caricamento scansioni…</div>}>
      <ScanWorkspace hosts={hosts} snapshots={snapshots} incidents={incidents} />
    </Suspense>
  )
}
