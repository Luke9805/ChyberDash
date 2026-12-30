import { Suspense, type ReactNode } from 'react'
import { AutoRefresh } from '@/components/auto-refresh'
import { Topbar } from '@/components/topbar'
import { getEngineStatus, getIncidents, getSettings } from '@/lib/api'
import { getCurrentUser } from '@/lib/auth'
import { exceedsThreshold } from '@/lib/severity'

async function TopbarWithData() {
  const [user, engine, incidents, settings] = await Promise.all([getCurrentUser(), getEngineStatus(), getIncidents(), getSettings()])
  const open = incidents.filter((incident) => incident.status !== 'risolto')
  // RS-3.3: la campanella mostra solo gli incident aperti sopra la soglia configurata.
  const alerts = open.filter((incident) => exceedsThreshold(incident.severity, settings.notifyThreshold))
  return <Topbar engine={engine} alerts={alerts} openIncidents={open.length} username={user.username} />
}

export default function DashboardLayout({ children }: { children: ReactNode }) {
  return (
    <main className="app-shell">
      <Suspense fallback={<header className="topbar" />}>
        <TopbarWithData />
      </Suspense>
      {children}
      <AutoRefresh />
    </main>
  )
}
