import { HistoryTimeline } from '@/components/history-timeline'
import { getHistory, getHosts, getSettings } from '@/lib/api'

export default async function HistoryPage() {
  const [entries, hosts, settings] = await Promise.all([getHistory(), getHosts(), getSettings()])
  return <HistoryTimeline entries={entries} hosts={hosts} retentionDays={settings.retentionDays} />
}
