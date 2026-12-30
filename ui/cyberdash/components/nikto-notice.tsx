'use client'

import { useState, useTransition } from 'react'
import { analyzeHost, type RetryResult, retryNikto } from '@/app/actions'
import type { Incident } from '@/lib/types'
import { Icon } from './icon'

const TITLE: Partial<Record<Incident['niktoStatus'], string>> = {
  interrotto: 'Nikto è stato interrotto',
  fallito: 'Nikto non è riuscito',
  parziale: 'Nikto ha controllato solo alcune porte',
}

export const niktoIncomplete = (incident: Incident) => incident.niktoStatus in TITLE

type NoticeProps = { title: string; text: string; button: string; action: () => Promise<RetryResult>; onStarted: () => void }

/** Controlli mancanti, con il pulsante per avviarli. */
function CheckNotice({ title, text, button, action, onStarted }: NoticeProps) {
  const [error, setError] = useState<string | null>(null)
  const [pending, start] = useTransition()

  function onClick() {
    setError(null)
    start(async () => {
      const result = await action()
      if (result.ok) onStarted()
      else setError(result.error)
    })
  }

  return (
    <div className="nikto-notice" role="note">
      <Icon name="alert" size={18} />
      <div>
        <strong>{title}</strong>
        <p>{text}</p>
        {error && <p className="text-alta" role="alert">{error}</p>}
      </div>
      <button type="button" className="compare-button" onClick={onClick} disabled={pending}>
        {pending ? <span className="spinner" /> : <Icon name="play" size={14} />} {button}
      </button>
    </div>
  )
}

/** Nikto interrotto o fallito. onStarted: l'incident è tornato in analisi. */
export function NiktoNotice({ incident, onStarted }: { incident: Incident; onStarted: (id: string) => void }) {
  const title = TITLE[incident.niktoStatus]
  if (!title) return null
  return (
    <CheckNotice
      title={title}
      text={`I problemi del server web non sono stati controllati del tutto: il rischio reale può essere più alto. Ripetendo Nikto, il report di ${incident.id} viene aggiornato.`}
      button="Ripeti scansione Nikto"
      action={() => retryNikto(incident.id)}
      onStarted={() => onStarted(incident.id)}
    />
  )
}

/** Porte mai passate dai controlli: succede se la prima scansione è di una versione precedente. */
export function BaselineNotice({ ip, ports, onStarted }: { ip: string; ports: number[]; onStarted: () => void }) {
  return (
    <CheckNotice
      title={ports.length === 1 ? `Porta ${ports[0]} non analizzata` : `${ports.length} porte non analizzate`}
      text={`${ports.length === 1 ? 'Non è mai passata' : `Le porte ${ports.join(', ')} non sono mai passate`} dai controlli di sicurezza: non è detto che ${ports.length === 1 ? 'sia sicura' : 'siano sicure'}.`}
      button={ports.length === 1 ? 'Analizza la porta' : 'Analizza le porte'}
      action={() => analyzeHost(ip)}
      onStarted={onStarted}
    />
  )
}
