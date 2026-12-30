'use client'

import { useRouter } from 'next/navigation'
import { useCallback, useEffect, useRef, useState } from 'react'
import { type ActionResult, chooseModel, getModels, removeModel, stopModelDownload } from '@/app/actions'
import { formatBytes } from '@/lib/format'
import type { OllamaModel } from '@/lib/types'
import { Icon } from './icon'

const DOWNLOAD_MS = 1500
const IDLE_MS = 15_000

const isBusy = (model: OllamaModel) => model.status === 'in download' || model.status === 'in verifica' || model.status === 'annullamento'

function state(model: OllamaModel): string {
  const size = model.sizeBytes ? formatBytes(model.sizeBytes) : null
  switch (model.status) {
    case 'in download':
      return model.progress == null ? 'Avvio del download…' : `Download: ${formatBytes(model.downloadedBytes ?? 0)}${size ? ` di ${size}` : ''}`
    case 'in verifica': return 'Verifica del file scaricato…'
    case 'annullamento': return 'Annullamento…'
    case 'scaricato': return ['Scaricato', size].filter(Boolean).join(' · ')
    default: return ['Da scaricare', size].filter(Boolean).join(' · ')
  }
}

/**
 * Modello di Ollama: scelta, download con avanzamento e rimozione. Le azioni sono immediate e non passano
 * dal salvataggio delle impostazioni; il download prosegue anche se si cambia pagina.
 */
export function ModelPanel() {
  const router = useRouter()
  const [models, setModels] = useState<OllamaModel[] | null>(null)
  const [problem, setProblem] = useState<string | null>(null) // elenco non disponibile
  const [error, setError] = useState<string | null>(null) // azione non riuscita
  const [pending, setPending] = useState<string | null>(null)
  const [confirming, setConfirming] = useState<string | null>(null)
  const downloading = useRef<string | null>(null)

  /** Restituisce tra quanti millisecondi rileggere l'elenco. */
  const load = useCallback(async (isCurrent: () => boolean = () => true): Promise<number> => {
    const result = await getModels()
    if (!isCurrent()) return IDLE_MS
    if (!result.ok) {
      setProblem(result.error)
      return DOWNLOAD_MS * 4
    }
    setProblem(null)
    setModels(result.models)
    const busy = result.models.find(isBusy)?.name ?? null
    if (downloading.current && !busy) router.refresh() // download finito: cambia anche lo stato del motore
    downloading.current = busy
    return busy ? DOWNLOAD_MS : IDLE_MS
  }, [router])

  // "pending" riavvia il giro: dopo ogni azione l'elenco si rilegge subito.
  useEffect(() => {
    if (pending) return
    let cancelled = false
    let timer: number | undefined
    const tick = async () => {
      window.clearTimeout(timer)
      if (document.hidden) return
      const delay = await load(() => !cancelled)
      if (cancelled) return
      window.clearTimeout(timer)
      timer = window.setTimeout(tick, delay)
    }
    tick()
    document.addEventListener('visibilitychange', tick)
    return () => {
      cancelled = true
      window.clearTimeout(timer)
      document.removeEventListener('visibilitychange', tick)
    }
  }, [load, pending])

  async function run(name: string, action: () => Promise<ActionResult>) {
    setPending(name)
    setError(null)
    setConfirming(null)
    const result = await action()
    if (!result.ok) setError(result.error)
    await load()
    setPending(null)
  }

  const busyModel = models?.find(isBusy)

  return (
    <section className="panel">
      <div className="panel-head"><div><p className="eyebrow">Ollama</p><h2>Modello linguistico locale</h2></div></div>
      <div className="panel-body">
        {problem && <p className="command-hint error" role="alert" style={{ margin: 0 }}>{problem}</p>}
        {!models && !problem && <p className="panel-note" style={{ margin: 0 }}>Caricamento dei modelli…</p>}
        <ul className="model-list">
          {models?.map((model) => {
            const busy = isBusy(model)
            const installed = model.status === 'scaricato'
            return (
              <li key={model.name} className={model.inUse ? 'in-use' : ''}>
                <div className="model-copy">
                  <strong>{model.name}{model.inUse && <span className="tag in-use">{installed ? 'In uso' : 'Scelto'}</span>}</strong>
                  <small>{model.description}</small>
                  <small role={busy ? 'status' : undefined}>{state(model)}</small>
                </div>
                <div className="model-actions">
                  {busy && model.progress != null && <span className="active-scan-percent">{model.progress}%</span>}
                  {busy && (
                    <button type="button" className="compare-button danger" disabled={pending !== null || model.status === 'annullamento'} onClick={() => run(model.name, stopModelDownload)} aria-label={`Annulla il download di ${model.name}`}>
                      <Icon name="stop" size={14} /> Annulla
                    </button>
                  )}
                  {!busy && !(installed && model.inUse) && (
                    <button
                      type="button"
                      className="compare-button"
                      disabled={pending !== null || (!installed && !!busyModel)}
                      title={!installed && busyModel ? `Prima deve finire il download di ${busyModel.name}` : undefined}
                      onClick={() => run(model.name, () => chooseModel(model.name))}
                      aria-label={`${installed ? 'Usa' : 'Scarica e usa'} ${model.name}`}
                    >
                      <Icon name={installed ? 'check' : 'play'} size={14} /> {installed ? 'Usa' : 'Scarica e usa'}
                    </button>
                  )}
                  {installed && confirming !== model.name && (
                    <button type="button" className="compare-button danger" disabled={pending !== null} onClick={() => setConfirming(model.name)} aria-label={`Rimuovi ${model.name}`}>
                      <Icon name="trash" size={14} /> Rimuovi
                    </button>
                  )}
                </div>
                {busy && (
                  <div className={`progress-bar ${model.progress == null || model.status === 'in verifica' ? 'indeterminate' : ''}`} role="progressbar" aria-label={`Download di ${model.name}`} aria-valuemin={0} aria-valuemax={100} aria-valuenow={model.progress ?? undefined}>
                    <i style={{ width: model.progress != null && model.status !== 'in verifica' ? `${model.progress}%` : undefined }} />
                  </div>
                )}
                {confirming === model.name && (
                  <div className="model-confirm" role="alertdialog" aria-label={`Rimuovere ${model.name}?`}>
                    <span>{model.inUse ? 'È il modello in uso: senza, i report usano solo regole automatiche. Rimuoverlo?' : 'Per usarlo di nuovo andrà riscaricato. Rimuoverlo?'}</span>
                    <button type="button" className="compare-button" onClick={() => setConfirming(null)}>Annulla</button>
                    <button type="button" className="compare-button danger" onClick={() => run(model.name, () => removeModel(model.name))}>Sì, rimuovi</button>
                  </div>
                )}
                {model.error && <p className="command-hint error" role="alert">{model.error}</p>}
              </li>
            )
          })}
        </ul>
        {error && <p className="command-hint error" role="alert">{error}</p>}
        <p className="panel-note">
          La scelta vale subito, senza salvare. Durante un download resta in uso il modello precedente. Senza una scheda grafica
          NVIDIA la valutazione di un incident può richiedere più di un minuto.
        </p>
      </div>
    </section>
  )
}
