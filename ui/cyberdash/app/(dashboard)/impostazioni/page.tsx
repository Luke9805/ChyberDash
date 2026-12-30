import { PasswordForm } from '@/components/password-form'
import { ResetForm } from '@/components/reset-form'
import { SettingsForm } from '@/components/settings-form'
import { getSettings } from '@/lib/api'
import { getCurrentUser } from '@/lib/auth'

export default async function SettingsPage() {
  const [settings, user] = await Promise.all([getSettings(), getCurrentUser()])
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
      <PasswordForm username={user.username} />
      {user.isAdmin && <ResetForm username={user.username} />}
    </div>
  )
}
