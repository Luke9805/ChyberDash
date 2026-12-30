import { Suspense } from 'react'
import { ModelChat } from '@/components/model-chat'
import { getHosts, getIncidents, getSettings } from '@/lib/api'
import { getCurrentUser } from '@/lib/auth'

export default async function ChatPage() {
  const [user, hosts, incidents, settings] = await Promise.all([getCurrentUser(), getHosts(), getIncidents(), getSettings()])
  return (
    // ModelChat legge ?su= dall'URL: con Cache Components serve un confine Suspense.
    <Suspense fallback={<div className="loading-block">Caricamento della chat…</div>}>
      <ModelChat
        username={user.username}
        model={settings.ollamaModel}
        hosts={hosts.map(({ ip, hostname }) => ({ ip, hostname }))}
        incidents={incidents.map(({ id, title }) => ({ id, title }))}
      />
    </Suspense>
  )
}
