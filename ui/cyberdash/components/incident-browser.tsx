'use client'

import Link from 'next/link'
import { useState, useTransition } from 'react'
import { reanalyzeIncident, updateIncidentStatus } from '@/app/actions'
import { formatDateTime, hostLabel } from '@/lib/format'
import { exceedsThreshold, SEVERITY_LABEL, SEVERITY_ORDER, severityRank } from '@/lib/severity'
import { useUrlSelection } from '@/lib/use-url-selection'
import type { HostDiff, Incident, IncidentStatus, PipelineRun, Severity } from '@/lib/types'
import { ActiveScans } from './active-scans'
import { Icon } from './icon'
import { NiktoNotice } from './nikto-notice'
import { DiffLines, PipelineStrip, ScoreRing, SeverityPill } from './ui'

export type IncidentContext = { diff: HostDiff | null; pipeline: PipelineRun }

type Props = {
  incidents: Incident[]
  context: Record<string, IncidentContext>
  /** Soglia di notifica delle impostazioni (RS-3.3). */
  threshold: Severity
}

function notificationText(incident: Incident, threshold: Severity): string {
  if (incident.notified) return incident.notifiedAt ? `email inviata il ${formatDateTime(incident.notifiedAt)}` : 'email inviata'
  if (incident.notifyError) return `email non inviata: ${incident.notifyError}`
  return exceedsThreshold(incident.severity, threshold) ? 'email in invio' : 'sotto la soglia di notifica'
}

function niktoText(incident: Incident): string {
  switch (incident.niktoStatus) {
    case 'completato': return `${incident.nikto.length} rilievi Nikto`
    case 'parziale': return `${incident.nikto.length} rilievi Nikto (controllo parziale)`
    case 'interrotto': return 'Nikto interrotto'
    case 'fallito': return 'Nikto non riuscito'
    case 'in attesa': return 'Nikto in attesa'
    default: return 'Nikto non eseguito (servizio non web)'
  }
}

/** Controlli mancanti: senza dirlo, "0 CVE" o "0 rilievi" sembrerebbero un esito positivo. */
function missingChecks(incident: Incident): string[] {
  const notes = []
  if (incident.niktoStatus === 'interrotto') notes.push('Nikto è stato interrotto: i problemi del server web non sono stati controllati.')
  if (incident.niktoStatus === 'fallito') notes.push('Nikto non è riuscito: i problemi del server web non sono stati controllati.')
  if (incident.niktoStatus === 'parziale') notes.push('Nikto ha controllato solo alcune delle porte web.')
  if (incident.cveChecked === false) notes.push('Il database CVE era vuoto: le vulnerabilità note non sono state controllate.')
  if (notes.length) notes.push('Il punteggio si basa solo sui controlli eseguiti e potrebbe essere più basso del rischio reale.')
  return notes
}

const STATUSES: IncidentStatus[] = ['aperto', 'in analisi', 'risolto']

function reportText(incident: Incident): string {
  return [
    `${incident.id} — ${incident.title}`,
    `Host: ${hostLabel(incident.host, incident.hostname)} · porte ${incident.ports.join(', ')} · gravità ${SEVERITY_LABEL[incident.severity]} (${incident.score}/100)`,
    '',
    incident.llm.riskDescription,
    '',
    ...missingChecks(incident),
    'CVE:',
    ...(incident.cves.length ? incident.cves.map((cve) => `- ${cve.cveId} (CVSS ${cve.cvss}${cve.minor ? ', minore per Debian' : ''}) ${cve.product} ${cve.version}: ${cve.summary}`) : [incident.cveChecked === false ? '- non controllate' : '- nessuna']),
    '',
    'Azioni consigliate:',
    ...incident.llm.mitigations.map((item, index) => `${index + 1}. [${SEVERITY_LABEL[item.level]}] ${item.title}: ${item.text}`),
  ].join('\n')
}

export function IncidentBrowser({ incidents, context, threshold }: Props) {
  const [selectedId, select] = useUrlSelection('id')
  const [statusOverride, setStatusOverride] = useState<Record<string, IncidentStatus>>({})
  const [severityFilter, setSeverityFilter] = useState<Severity | 'tutte'>('tutte')
  const [showResolved, setShowResolved] = useState(true)
  const [copied, setCopied] = useState(false)
  const [statusError, setStatusError] = useState<string | null>(null)
  /** Incident tornato in analisi dopo "Ripeti scansione Nikto" o "Rivaluta": sparisce dall'elenco finché il report non è pronto. */
  const [retrying, setRetrying] = useState<{ id: string; count: number }>({ id: '', count: 0 })
  const [saving, startSaving] = useTransition()
  const [reanalyzing, startReanalyzing] = useTransition()

  const withStatus = incidents.map((incident) => ({ ...incident, status: statusOverride[incident.id] ?? incident.status }))
  const sorted = [...withStatus].sort((a, b) => Number(a.status === 'risolto') - Number(b.status === 'risolto') || severityRank(b.severity) - severityRank(a.severity))
  const visible = sorted.filter((incident) => (severityFilter === 'tutte' || incident.severity === severityFilter) && (showResolved || incident.status !== 'risolto'))

  const selected = withStatus.find((item) => item.id === selectedId)
  const waitingReport = !selected && selectedId !== null && retrying.id === selectedId
  const incident = waitingReport ? undefined : selected ?? visible[0] ?? sorted[0]
  const ctx = incident ? context[incident.id] : undefined

  /** Cambio di stato salvato sul backend; in caso di errore si torna allo stato precedente. */
  function changeStatus(id: string, status: IncidentStatus) {
    setStatusError(null)
    setStatusOverride((current) => ({ ...current, [id]: status }))
    startSaving(async () => {
      const result = await updateIncidentStatus(id, status)
      if (!result.ok) setStatusError(result.error)
      // Dopo il salvataggio la pagina riceve i dati aggiornati: l'override non serve più.
      setStatusOverride((current) => {
        const next = { ...current }
        delete next[id]
        return next
      })
    })
  }

  function onRestarted(id: string) {
    select(id) // l'URL lo ricorda: a fine analisi si riapre da solo
    setRetrying((current) => ({ id, count: current.count + 1 }))
  }

  function reanalyze(id: string) {
    setStatusError(null)
    startReanalyzing(async () => {
      const result = await reanalyzeIncident(id)
      if (result.ok) onRestarted(id)
      else setStatusError(result.error)
    })
  }

  async function copyReport() {
    if (!incident) return
    await navigator.clipboard?.writeText(reportText(incident))
    setCopied(true)
    window.setTimeout(() => setCopied(false), 1200)
  }

  return (
    <section className="workspace">
      <aside className="sidebar">
        <div className="sidebar-head"><p className="eyebrow">Incident</p></div>
        <div className="sidebar-filters">
          {(['tutte', ...[...SEVERITY_ORDER].reverse()] as const).map((level) => (
            <button key={level} className={`filter-chip ${severityFilter === level ? 'active' : ''}`} onClick={() => setSeverityFilter(level)}>
              {level === 'tutte' ? 'Tutte' : SEVERITY_LABEL[level]}
            </button>
          ))}
          <button className={`filter-chip ${showResolved ? '' : 'active'}`} onClick={() => setShowResolved((value) => !value)}>
            {showResolved ? 'Nascondi risolti' : 'Mostra risolti'}
          </button>
        </div>
        <div className="scan-list">
          {visible.length === 0 && <p className="popover-empty">Nessun incident con questi filtri.</p>}
          {visible.map((item) => (
            <button key={item.id} onClick={() => select(item.id)} className={`scan-item incident-item ${incident?.id === item.id ? 'active' : ''}`}>
              <span className={`status-dot ${item.status === 'risolto' ? 'offline' : item.severity}`} />
              <span className="scan-copy">
                <strong>{item.id} · {item.host}</strong>
                {item.hostname && <small>{item.hostname}</small>}
                <small>{item.title}</small>
                <small>{SEVERITY_LABEL[item.severity]} · {item.status} · {formatDateTime(item.createdAt)}</small>
              </span>
            </button>
          ))}
        </div>
        <div className="sidebar-footer">
          <Icon name="alert" size={17} /><span>Aperti</span><span>{withStatus.filter((item) => item.status !== 'risolto').length}</span>
        </div>
      </aside>

      <div className="content">
        <ActiveScans refreshKey={String(retrying.count)} />
        {!incident ? (
          <div className="compare-empty">{waitingReport ? `${selectedId} è di nuovo in analisi: il report aggiornato compare qui a fine analisi.` : 'Nessun incident registrato.'}</div>
        ) : (
          <>
            <div className="intro">
              <div>
                <p className="eyebrow">Incident {incident.id} · {formatDateTime(incident.createdAt)}</p>
                <h1>{incident.title}</h1>
                <p>Host <b>{hostLabel(incident.host, incident.hostname)}</b> · porta {incident.ports.join(', ')} · snapshot {incident.snapshotId} · {notificationText(incident, threshold)}</p>
              </div>
              <div className="intro-tools">
                <ScoreRing score={incident.score} large />
              </div>
            </div>

            <section className="result-card" style={{ marginTop: 0 }}>
              <header className="result-header">
                <div className="host-title">
                  <span className={`host-icon ${incident.status === 'risolto' ? '' : 'danger'}`}><Icon name={incident.status === 'risolto' ? 'shield' : 'alert'} size={18} /></span>
                  <div>
                    <div><h2>{incident.id}</h2><SeverityPill level={incident.severity} /><span className={`live-pill ${incident.status === 'risolto' ? '' : 'warning'}`}>{incident.status}</span></div>
                    <p>Punteggio {incident.score}/100 · {incident.cveChecked === false ? 'CVE non controllate' : `${incident.cves.length} CVE`} · {niktoText(incident)}</p>
                  </div>
                </div>
                <div className="result-actions">
                  <button onClick={copyReport}><Icon name="copy" size={16} /> {copied ? 'Copiato' : 'Copia report'}</button>
                  <button onClick={() => reanalyze(incident.id)} disabled={reanalyzing} title="Ricalcola CVE, punteggio e report con i dati attuali. Nikto non viene ripetuto.">
                    {reanalyzing ? <span className="spinner" /> : <Icon name="radar" size={16} />} Rivaluta
                  </button>
                  <Link href={`/chiedi?su=${incident.id}`}><Icon name="sparkle" size={16} /> Chiedi al modello</Link>
                  <Link href={`/scansioni?host=${incident.host}`}><Icon name="server" size={16} /> Host</Link>
                  <select
                    aria-label="Stato dell'incident"
                    value={incident.status}
                    onChange={(event) => changeStatus(incident.id, event.target.value as IncidentStatus)}
                    disabled={saving}
                    style={{ height: 31, color: '#c6d1cc', background: '#121715', border: '1px solid #29312d', borderRadius: 6, padding: '0 8px', fontSize: 11 }}
                  >
                    {STATUSES.map((status) => <option key={status} value={status}>Stato: {status}</option>)}
                  </select>
                </div>
              </header>

              <NiktoNotice
                key={incident.id}
                incident={incident}
                onStarted={onRestarted}
              />
              {statusError && <p className="command-hint error" role="alert" style={{ margin: '10px 18px 0' }}>{statusError}</p>}
              <div className="detail-section">
                <div className="section-heading"><div><p className="eyebrow">Valutazione dell&apos;LLM locale</p><h2>Cosa fare</h2></div></div>
                <div className="llm-box">
                  {incident.llm.riskDescription}
                  <div className="llm-meta">
                    <span><Icon name="cpu" size={12} /> {incident.llm.model}</span>
                    <span>inferenza {incident.llm.durationS.toFixed(1)} s</span>
                    <span>generato {formatDateTime(incident.llm.generatedAt)}</span>
                  </div>
                </div>
                <ol className="steps" style={{ marginTop: 14 }}>
                  {incident.llm.mitigations.map((item) => (
                    <li key={item.title}>
                      <div><strong>{item.title}</strong><p>{item.text}</p></div>
                      <SeverityPill level={item.level} />
                    </li>
                  ))}
                </ol>
              </div>

              <div className="detail-section">
                <div className="section-heading"><div><p className="eyebrow">Correlazione con il database CVE</p><h2>Quanto è grave</h2></div><span className="results-count">{incident.cveChecked === false ? 'non controllate' : `${incident.cves.length} CVE`}</span></div>
                {missingChecks(incident).length > 0 && (
                  <p className="retention-note" style={{ margin: '0 0 14px' }}><Icon name="alert" size={16} /><span>{missingChecks(incident).join(' ')}</span></p>
                )}
                {incident.cvesExcluded.length > 0 && (
                  <details className="excluded-cves">
                    <summary>{incident.cvesExcluded.length === 1 ? '1 CVE esclusa' : `${incident.cvesExcluded.length} CVE escluse`}: già corrette o non rilevanti nel pacchetto Debian installato</summary>
                    <p>{incident.cvesExcluded.join(', ')}</p>
                  </details>
                )}
                <div className="ports-table">
                  <div className="port-row cve-row table-head"><span>CVE</span><span>CVSS</span><span>DESCRIZIONE</span><span>GRAVITÀ</span></div>
                  {incident.cves.length === 0 && <div className="port-row empty">{incident.cveChecked === false ? 'CVE non controllate: scarica il database in Impostazioni → Vulnerabilità note.' : 'Nessuna CVE aperta per le versioni rilevate: la valutazione si basa sulla configurazione del servizio.'}</div>}
                  {incident.cves.map((cve) => (
                    <div className="port-row cve-row" key={cve.cveId}>
                      <span><strong>{cve.cveId}</strong></span>
                      <span><strong className={`text-${cve.severity}`}>{cve.cvss.toFixed(1)}</strong></span>
                      <span>{cve.summary}<br /><small>{cve.product} {cve.version}{cve.distro && ` · pacchetto ${cve.distro}`}</small></span>
                      <span>
                        <SeverityPill level={cve.severity} />
                        {cve.minor && <small className="minor-note" title="Per Debian è un problema minore: nel punteggio conta al massimo 5.">Minore per Debian</small>}
                      </span>
                    </div>
                  ))}
                </div>

                {incident.niktoRun && (
                  <>
                    <h3 style={{ marginTop: 22 }}>Rilievi Nikto</h3>
                    <div className="ports-table">
                      <div className="port-row nikto-row table-head"><span>PORTA</span><span>PERCORSO</span><span>DESCRIZIONE</span><span>RIF.</span></div>
                      {incident.nikto.map((finding) => (
                        <div className="port-row nikto-row" key={finding.id}>
                          <span><strong>{finding.port}</strong></span>
                          <span className="version">{finding.path}</span>
                          <span>{finding.description}</span>
                          <span className="version">{finding.reference ?? '—'}</span>
                        </div>
                      ))}
                    </div>
                  </>
                )}
              </div>

              {ctx && (
                <div className="detail-section">
                  <div className="section-heading"><div><p className="eyebrow">Origine · snapshot {incident.snapshotId}</p><h2>Cosa è successo</h2></div></div>
                  {ctx.diff && <div className="diff-list" style={{ marginTop: 0, marginBottom: 16 }}><DiffLines diff={ctx.diff} showHost /></div>}
                  <PipelineStrip run={ctx.pipeline} />
                </div>
              )}
            </section>
          </>
        )}
        <footer className="page-footer"><span>Report generati in locale tramite Ollama</span><span>Verifica sempre i suggerimenti prima di applicarli</span></footer>
      </div>
    </section>
  )
}
