import { SettingsForm } from '@/components/settings-form'
import { getSettings } from '@/lib/api'

export default async function SettingsPage() {
  const settings = await getSettings()
  return (
    <div className="content">
      <div className="intro">
        <div>
          <p className="eyebrow">Configurazione</p>
          <h1>Impostazioni</h1>
          <p>Frequenza delle scansioni, reti autorizzate, soglie di notifica e modello di analisi.</p>
        </div>
      </div>
      <SettingsForm initial={settings} />
    </div>
  )
}
