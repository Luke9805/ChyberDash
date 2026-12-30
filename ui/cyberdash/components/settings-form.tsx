'use client'

import { type FormEvent, useState } from 'react'
import { saveSettings, sendTestEmail, type TestEmailResult } from '@/app/actions'
import { SEVERITY_LABEL, SEVERITY_ORDER } from '@/lib/severity'
import type { NotifyChannel, Settings } from '@/lib/types'
import { Icon } from './icon'

const CHANNEL_LABEL: Record<NotifyChannel, string> = { email: 'Email', telegram: 'Telegram', webhook: 'Webhook' }
const CHANNEL_HINT: Record<NotifyChannel, string> = { email: 'Destinatari email', telegram: 'Chat ID', webhook: 'URL del webhook interno' }
/** Per ora il backend invia solo email (SMTP); gli altri canali restano visibili ma non selezionabili. */
const SUPPORTED: NotifyChannel[] = ['email']

const parseSubnets = (text: string) => text.split(/[\s,]+/).filter(Boolean)

export function SettingsForm({ initial }: { initial: Settings }) {
  const [baseline, setBaseline] = useState(initial) // ultime impostazioni salvate
  const [values, setValues] = useState(initial)
  const [subnets, setSubnets] = useState(initial.targetSubnets.join('\n'))
  const [errors, setErrors] = useState<Partial<Record<keyof Settings, string>>>({})
  const [saving, setSaving] = useState(false)
  const [saved, setSaved] = useState(false)
  const [message, setMessage] = useState<string | null>(null)
  const [testing, setTesting] = useState(false)
  const [testResult, setTestResult] = useState<TestEmailResult | null>(null)

  // values.targetSubnets non segue il testo in modifica: le reti si leggono da "subnets".
  const draft: Settings = { ...values, targetSubnets: parseSubnets(subnets) }
  const dirty = (Object.keys(baseline) as (keyof Settings)[]).some((key) => String(draft[key]) !== String(baseline[key]))

  async function onTestEmail() {
    setTesting(true)
    setTestResult(null)
    setTestResult(await sendTestEmail(values.notifyTarget))
    setTesting(false)
  }

  const set = <K extends keyof Settings>(key: K, value: Settings[K]) => {
    setValues((current) => ({ ...current, [key]: value }))
    // Il campo modificato non mostra più l'errore del salvataggio precedente.
    setErrors((current) => {
      const next = { ...current }
      delete next[key]
      return next
    })
  }

  async function onSubmit(event: FormEvent) {
    event.preventDefault()
    setSaving(true)
    setMessage(null)
    const result = await saveSettings(draft)
    setSaving(false)
    if (!result.ok) {
      setErrors(result.errors)
      setMessage(result.message ?? 'Impostazioni non salvate: controlla i campi evidenziati.')
      return
    }
    setErrors({})
    // Il backend normalizza le reti (ad es. 192.168.1.7/24 → 192.168.1.0/24).
    setBaseline(result.settings)
    setValues(result.settings)
    setSubnets(result.settings.targetSubnets.join('\n'))
    setSaved(true)
    window.setTimeout(() => setSaved(false), 2200)
  }

  return (
    <form onSubmit={onSubmit}>
      <div className="settings-grid">
        <section className="panel">
          <div className="panel-head"><div><p className="eyebrow">Nmap</p><h2>Scansione periodica</h2></div></div>
          <div className="panel-body form-grid">
            <label className="field">
              <span>Intervallo tra le scansioni</span>
              <div className="inline-field">
                <input type="number" min={5} max={1440} value={values.intervalMin} onChange={(e) => set('intervalMin', Number(e.target.value))} />
                <select value="min" disabled aria-label="Unità"><option value="min">minuti</option></select>
              </div>
              {errors.intervalMin ? <small className="error">{errors.intervalMin}</small> : <small>Ogni scansione salva uno snapshot e lo confronta con il precedente.</small>}
            </label>
            <label className="field">
              <span>Sottoreti autorizzate</span>
              <textarea value={subnets} onChange={(e) => { setSubnets(e.target.value); set('targetSubnets', values.targetSubnets) }} spellCheck={false} />
              {errors.targetSubnets ? <small className="error">{errors.targetSubnets}</small> : <small>Una per riga, in notazione CIDR. Gli scanner non possono uscire da queste reti, nemmeno con le scansioni manuali. Nessuna rete = scansioni sospese.</small>}
            </label>
          </div>
        </section>

        <section className="panel">
          <div className="panel-head"><div><p className="eyebrow">Notifiche</p><h2>Avvisi all&apos;amministratore</h2></div></div>
          <div className="panel-body form-grid">
            <div className="field">
              <span>Soglia di gravità</span>
              <div className="segmented" role="radiogroup" aria-label="Soglia di gravità">
                {SEVERITY_ORDER.map((level) => (
                  <button type="button" role="radio" aria-checked={values.notifyThreshold === level} key={level} className={values.notifyThreshold === level ? 'active' : ''} onClick={() => set('notifyThreshold', level)}>
                    {SEVERITY_LABEL[level]}
                  </button>
                ))}
              </div>
              {errors.notifyThreshold && <small className="error">{errors.notifyThreshold}</small>}
              <small>Si ricevono notifiche solo per gli incident di gravità {SEVERITY_LABEL[values.notifyThreshold].toLowerCase()} o superiore, per evitare troppi avvisi.</small>
            </div>
            <label className="field">
              <span>Canale</span>
              <select value={values.notifyChannel} onChange={(e) => set('notifyChannel', e.target.value as NotifyChannel)}>
                {(Object.keys(CHANNEL_LABEL) as NotifyChannel[]).map((channel) => (
                  <option key={channel} value={channel} disabled={!SUPPORTED.includes(channel)}>{CHANNEL_LABEL[channel]}{SUPPORTED.includes(channel) ? '' : ' (non disponibile)'}</option>
                ))}
              </select>
              {errors.notifyChannel && <small className="error">{errors.notifyChannel}</small>}
            </label>
            <label className="field">
              <span>{CHANNEL_HINT[values.notifyChannel]}</span>
              <div className="inline-field">
                <input value={values.notifyTarget} onChange={(e) => { set('notifyTarget', e.target.value); setTestResult(null) }} placeholder="admin@example.org" spellCheck={false} />
                {values.notifyChannel === 'email' && (
                  <button type="button" className="compare-button" onClick={onTestEmail} disabled={testing || !values.notifyTarget.trim()}>
                    {testing ? <span className="spinner" /> : <Icon name="bell" size={14} />} Prova
                  </button>
                )}
              </div>
              {errors.notifyTarget
                ? <small className="error">{errors.notifyTarget}</small>
                : testResult
                  ? <small className={testResult.ok ? '' : 'error'} role={testResult.ok ? 'status' : 'alert'}>{testResult.message}</small>
                  : <small>Uno o più indirizzi separati da virgola; vuoto = nessuna notifica. Il server SMTP si configura nel .env.</small>}
            </label>
          </div>
        </section>

        <section className="panel">
          <div className="panel-head"><div><p className="eyebrow">Ollama</p><h2>Modello linguistico locale</h2></div></div>
          <div className="panel-body form-grid">
            <label className="field">
              <span>Modello</span>
              <input value={values.ollamaModel} onChange={(e) => set('ollamaModel', e.target.value)} spellCheck={false} />
              {errors.ollamaModel ? <small className="error">{errors.ollamaModel}</small> : <small>Un modello quantizzato da pochi miliardi di parametri resta sotto i 60 s per incident su una macchina con 16 GB di RAM.</small>}
            </label>
          </div>
        </section>

        <section className="panel">
          <div className="panel-head"><div><p className="eyebrow">Privacy</p><h2>Conservazione dei dati</h2></div></div>
          <div className="panel-body form-grid">
            <label className="field">
              <span>Conserva lo storico per</span>
              <div className="inline-field">
                <input type="number" min={1} max={90} value={values.retentionDays} onChange={(e) => set('retentionDays', Number(e.target.value))} />
                <select value="giorni" disabled aria-label="Unità"><option value="giorni">giorni</option></select>
              </div>
              {errors.retentionDays ? <small className="error">{errors.retentionDays}</small> : <small>Al massimo 90 giorni; i dati più vecchi si cancellano entro un&apos;ora. Si conservano solo metadati tecnici (IP, porte, versioni), mai il traffico degli utenti.</small>}
            </label>
          </div>
        </section>
      </div>

      <div className="form-actions">
        {message
          ? <span className="command-hint error" role="alert" style={{ margin: 0 }}>{message}</span>
          : <span className="panel-note" style={{ margin: 0 }}><Icon name="lock" size={12} /> Solo gli utenti autenticati possono modificare le soglie.</span>}
        <button type="button" className="compare-button" onClick={() => { setValues(baseline); setSubnets(baseline.targetSubnets.join('\n')); setErrors({}); setMessage(null) }}>Annulla</button>
        <button type="submit" className="run-button" disabled={saving}>
          {saving ? <span className="spinner" /> : <Icon name="check" size={16} />} Salva impostazioni
        </button>
      </div>

      {/* Sempre visibile: sugli schermi bassi il pulsante in fondo al modulo resta fuori vista. */}
      {dirty && (
        <div className="toast unsaved" role="status">
          <Icon name="alert" size={16} />
          <span>{message ?? 'Modifiche non salvate'}</span>
          <button type="submit" className="run-button" disabled={saving}>
            {saving ? <span className="spinner" /> : <Icon name="check" size={16} />} Salva
          </button>
        </div>
      )}
      {saved && !dirty && <div className="toast" role="status"><Icon name="check" size={16} /> Impostazioni salvate</div>}
    </form>
  )
}
