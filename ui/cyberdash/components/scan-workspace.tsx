'use client'

import Link from 'next/link'
import { type FormEvent, useEffect, useMemo, useRef, useState } from 'react'
import { getScanJob, runManualScan } from '@/app/actions'
import { diffHost } from '@/lib/diff'
import { formatDateTime, formatLatency, nmapOutput, PROFILE_LABEL, portVersion } from '@/lib/format'
import { SEVERITY_LABEL } from '@/lib/severity'
import { useUrlSelection } from '@/lib/use-url-selection'
import type { HistoryEntry } from '@/lib/api'
import type { HostDiff, HostOverview, HostScan, Incident, PortCheck, ScanJob, ScanProfile, Snapshot } from '@/lib/types'
import { ActiveScans } from './active-scans'
import { Icon } from './icon'
import { BaselineNotice, NiktoNotice, niktoIncomplete } from './nikto-notice'
import { DiffLines, hostCheck, isUnverified, RiskPill, ScoreRing } from './ui'

type Props = {
  hosts: HostOverview[]
  snapshots: Snapshot[]
  incidents: Incident[]
  /** Storico con i confronti calcolati dal backend (ultimo stato noto di ogni host). */
  history: HistoryEntry[]
}

const STATUS_PILL = { online: 'Online', warning: 'Attenzione', offline: 'Offline' } as const

/** Ogni quanto chiedere al backend lo stato di una scansione manuale. */
const POLL_MS = 2000

const isActive = (job: ScanJob | null) => job?.status === 'in coda' || job?.status === 'in corso'

function jobMessage(job: ScanJob): string {
  switch (job.status) {
    case 'in coda': return `Scansione di ${job.target} in coda: scanner-nmap la avvia appena libero…`
    case 'in corso': return `Scansione di ${job.target} in corso (${PROFILE_LABEL[job.profile]})…`
    case 'completata': return `Scansione di ${job.target} completata: snapshot ${job.snapshotId}, confrontato con il precedente.`
    case 'fallita': return `Scansione di ${job.target} fallita: host non raggiungibile o errore di Nmap (vedi data/status/ nel volume).`
    case 'interrotta': return `Scansione di ${job.target} bloccata: nessuno snapshot salvato.`
  }
}

export function ScanWorkspace({ hosts, snapshots, incidents, history: historyEntries }: Props) {
  const [urlHost, setUrlHost] = useUrlSelection('host')
  const inputRef = useRef<HTMLInputElement>(null)

  const [target, setTarget] = useState('')
  const [profile, setProfile] = useState<ScanProfile>('servizi')
  const [submitting, setSubmitting] = useState(false)
  const [niktoRetries, setNiktoRetries] = useState(0)
  const [job, setJob] = useState<ScanJob | null>(null)
  const [scanError, setScanError] = useState<string | null>(null)
  const running = submitting || isActive(job)
  const [copied, setCopied] = useState(false)
  const [terminalOpen, setTerminalOpen] = useState(false)
  const [terminalTab, setTerminalTab] = useState<'nmap' | 'nikto'>('nmap')
  const [compareMode, setCompareMode] = useState(false)
  const [compareIds, setCompareIds] = useState<string[]>([])

  // L'host selezionato vive nell'URL (?host=), così i link da Panoramica e Incident lo aprono direttamente.
  const selectedIp = hosts.some((host) => host.ip === urlHost) ? urlHost! : hosts[0]?.ip
  const host = hosts.find((item) => item.ip === selectedIp)

  /** Tutte le scansioni dell'host selezionato, dalla più recente. */
  const history = useMemo(
    () => snapshots.flatMap((snapshot) => {
      const scan = snapshot.hosts.find((item) => item.ip === selectedIp)
      return scan ? [{ snapshot, scan }] : []
    }),
    [snapshots, selectedIp],
  )
  // Un host visto l'ultima volta prima degli snapshot caricati: si mostra la sua ultima scansione nota.
  const latest = history[0] ?? (host && {
    snapshot: { id: '—', takenAt: host.lastSeen, kind: 'periodica', profile: 'servizi', target: host.ip, durationS: 0, hosts: [host] } satisfies Snapshot,
    scan: host as HostScan,
  })
  const previous = history[1]
  const scan: HostScan | undefined = latest?.scan

  /** Confronti del backend per snapshot: sono quelli che hanno deciso Nikto, CVE e LLM. Il backend confronta
   *  con l'ultimo stato noto dell'host (un dispositivo tornato dallo standby non ha porte "nuove", una
   *  scansione rapida non chiude le porte che non controlla), quindi non si ricalcolano qui. */
  const backendDiffs = useMemo(() => new Map(historyEntries.map((entry) => [entry.snapshot.id, entry.diff])), [historyEntries])

  /** Variazioni dell'host selezionato in uno snapshot; null se invariato. */
  function hostDiffAt(index: number): HostDiff | null {
    const item = history[index]
    if (!item) return null
    const fromBackend = backendDiffs.get(item.snapshot.id)
    // Snapshot fuori dallo storico caricato: confronto semplice con la scansione precedente dell'host.
    if (!fromBackend) return diffHost(history[index + 1]?.scan, item.scan)
    return fromBackend.hosts.find((hostDiff) => hostDiff.ip === selectedIp) ?? null
  }

  const diff = history[0] ? hostDiffAt(0) : null

  const hostIncidents = incidents.filter((incident) => incident.host === selectedIp)
  const incident = hostIncidents.find((item) => item.status !== 'risolto')
  const checks = new Map(host?.portChecks.map((check) => [check.port, check]))
  const portsWith = (status: PortCheck['status']) => host?.portChecks.filter((check) => check.status === status).map((check) => check.port) ?? []
  const unverified = portsWith('non verificata')
  const niktoMissing = hostIncidents.find((item) => niktoIncomplete(item) && item.ports.some((port) => unverified.includes(port)))
  const analyzing = portsWith('in analisi')
  const neverAnalyzed = portsWith('non analizzata')
  const riskUnknown = incident ? isUnverified(incident.severity, unverified.some((port) => incident.ports.includes(port)) ? 'non verificata' : 'verificata') : false
  const rawNmap = latest && host ? nmapOutput(latest.snapshot, latest.scan, host.hostname) : ''
  const rawNikto = incident?.rawNikto
  const output = terminalTab === 'nikto' && rawNikto ? rawNikto : rawNmap

  const hostLastChange = (() => {
    for (let i = 0; i < history.length; i++) {
      if (hostDiffAt(i)) return history[i].snapshot
    }
    return null
  })()

  function selectHost(ip: string) {
    setCompareIds([])
    setTerminalTab('nmap')
    setUrlHost(ip)
  }

  // La scansione è asincrona: si chiede lo stato al backend finché non è completata o fallita.
  // Quando è completata, l'azione aggiorna i dati della pagina (nuovo snapshot e host).
  // Ogni risposta crea un nuovo oggetto job, quindi l'effetto si ripete finché il job è attivo.
  useEffect(() => {
    if (!job || !isActive(job)) return
    let cancelled = false
    const timer = window.setTimeout(async () => {
      const result = await getScanJob(job.id)
      if (cancelled) return
      if (result.ok) setJob(result.job)
      else {
        setScanError(result.error)
        setJob(null)
      }
    }, POLL_MS)
    return () => {
      cancelled = true
      window.clearTimeout(timer)
    }
  }, [job])

  // A scansione completata si apre l'host scansionato, se è un singolo IP già in elenco.
  // Una volta sola per scansione: dopo, l'utente può scegliere un altro host.
  const doneJob = job?.status === 'completata' ? job : null
  const openedJobId = useRef<string | null>(null)
  useEffect(() => {
    if (!doneJob || openedJobId.current === doneJob.id || !hosts.some((item) => item.ip === doneJob.target)) return
    openedJobId.current = doneJob.id
    setUrlHost(doneJob.target)
  }, [doneJob, hosts, setUrlHost])

  async function onRunScan(event: FormEvent) {
    event.preventDefault()
    if (running) return
    const value = target.trim() || selectedIp
    if (!value) {
      setScanError('Inserisci un indirizzo IP, una rete CIDR o un hostname.')
      return
    }
    setSubmitting(true)
    setScanError(null)
    setJob(null)
    const result = await runManualScan(value, profile)
    setSubmitting(false)
    if (!result.ok) {
      setScanError(result.error)
      return
    }
    setJob(result.job)
    setTarget('')
  }

  async function copyOutput() {
    await navigator.clipboard?.writeText(output)
    setCopied(true)
    window.setTimeout(() => setCopied(false), 1200)
  }

  function toggleCompare(id: string) {
    setCompareIds((current) => current.includes(id) ? current.filter((item) => item !== id) : current.length < 2 ? [...current, id] : [current[1], id])
  }

  function openCompare() {
    // Di default confronta l'ultimo snapshot con quello precedente all'ultima variazione.
    if (!compareMode && compareIds.length === 0 && previous && latest) {
      const changeIndex = hostLastChange ? history.findIndex((item) => item.snapshot.id === hostLastChange.id) : 0
      // Termine di confronto: l'ultima scansione con l'host acceso (da spento non mostra porte da confrontare).
      const before = history.slice(changeIndex + 1).find((item) => item.scan.status !== 'offline') ?? history[changeIndex + 1] ?? previous
      setCompareIds([latest.snapshot.id, before.snapshot.id])
    }
    setCompareMode((value) => !value)
  }

  // Confronto: lo snapshot più vecchio a sinistra, il più recente a destra.
  const compared = history.filter((item) => compareIds.includes(item.snapshot.id)).reverse()
  const compareDiff = compared.length === 2 ? diffHost(compared[0].scan, compared[1].scan) : null
  const compareOpened = compareDiff ? [...compareDiff.added, ...compareDiff.changed.map((change) => change.after)] : []

  const commandForm = (
    <>
      <form className="command-card" onSubmit={onRunScan}>
        <div className="target-field">
          <span className="prompt">›</span>
          <input ref={inputRef} value={target} onChange={(e) => setTarget(e.target.value)} placeholder={selectedIp ? `IP, rete CIDR o hostname (vuoto = ${selectedIp})` : 'IP, rete CIDR o hostname, ad es. 192.168.1.0/24'} aria-label="Host da scansionare" list="host-noti" />
          <datalist id="host-noti">{hosts.map((item) => <option key={item.ip} value={item.ip}>{item.hostname}</option>)}</datalist>
          <select value={profile} onChange={(e) => setProfile(e.target.value as ScanProfile)} aria-label="Profilo di scansione">
            {(Object.keys(PROFILE_LABEL) as ScanProfile[]).map((key) => <option key={key} value={key}>{PROFILE_LABEL[key]}</option>)}
          </select>
        </div>
        <button className="run-button" type="submit" disabled={running}>
          {running ? <span className="spinner" /> : <Icon name="play" size={17} />} {running ? (job?.status === 'in coda' ? 'In coda…' : 'Scansione…') : 'Avvia scansione'}
        </button>
      </form>
      <p className={`command-hint ${scanError ? 'error' : ''}`}>
        <span>{scanError ?? (job ? jobMessage(job) : 'Lo snapshot manuale viene confrontato con il precedente come quelli periodici.')}</span>
        <span>Solo reti autorizzate</span>
      </p>
      <ActiveScans refreshKey={`${job?.id} ${job?.status} ${niktoRetries}`} />
    </>
  )

  if (!host || !latest || !scan) {
    return (
      <div className="content">
        <div className="intro">
          <div>
            <p className="eyebrow">Rilevamento topologia · Nmap</p>
            <h1>Scansioni</h1>
            <p>Nessun host ancora rilevato. Le scansioni periodiche partono dopo aver autorizzato almeno una sottorete nelle <Link className="text-link" href="/impostazioni">Impostazioni</Link>; puoi anche avviarne una manuale.</p>
          </div>
        </div>
        {commandForm}
        <footer className="page-footer"><span>CyberDash v0.1</span><span>Solo per reti autorizzate</span></footer>
      </div>
    )
  }

  return (
    <section className="workspace">
      <aside className="sidebar">
        {compareMode ? (
          <>
            <div className="sidebar-head"><p className="eyebrow">Snapshot di {host.hostname ?? host.ip}</p></div>
            <div className="scan-list">
              {history.map(({ snapshot }, index) => {
                const changed = hostDiffAt(index)
                return (
                  <button key={snapshot.id} onClick={() => toggleCompare(snapshot.id)} className={`scan-item ${compareIds.includes(snapshot.id) ? 'compare-selected' : ''}`}>
                    <span className="check-box">{compareIds.includes(snapshot.id) ? '✓' : ''}</span>
                    <span className={`status-dot ${changed ? 'warning' : 'offline'}`} />
                    <span className="scan-copy">
                      <strong>{formatDateTime(snapshot.takenAt)}</strong>
                      <small>{snapshot.id} · {snapshot.kind} · {changed ? 'variazione' : 'invariato'}</small>
                    </span>
                  </button>
                )
              })}
            </div>
          </>
        ) : (
          <>
            <div className="sidebar-head">
              <p className="eyebrow">Host monitorati</p>
              <button className="mini-button" onClick={() => { setTarget(''); inputRef.current?.focus() }} aria-label="Nuova scansione manuale"><Icon name="plus" size={16} /></button>
            </div>
            <div className="scan-list">
              {hosts.map((item) => (
                <button key={item.ip} onClick={() => selectHost(item.ip)} className={`scan-item ${selectedIp === item.ip ? 'active' : ''}`} aria-current={selectedIp === item.ip}>
                  <span className={`status-dot ${item.status !== 'offline' && isUnverified(item.maxSeverity, hostCheck(item)) ? 'warning' : item.maxSeverity ?? item.status}`} />
                  <span className="scan-copy">
                    <strong>{item.ip}</strong>
                    <small>{item.hostname ?? item.role} · {item.status === 'offline' ? 'offline' : `${item.ports.length} porte aperte`}</small>
                  </span>
                  <Icon name="chevron" size={15} />
                </button>
              ))}
            </div>
          </>
        )}
        <div className="sidebar-footer">
          <Icon name="history" size={17} /><span>Snapshot salvati</span><span>{snapshots.length}</span>
        </div>
      </aside>

      <div className="content">
        <div className="intro">
          <div>
            <p className="eyebrow">Rilevamento topologia · Nmap</p>
            <h1>Scansioni</h1>
            <p>Le scansioni periodiche partono in automatico; qui puoi avviarne una manuale su un host autorizzato.</p>
          </div>
          <div className="intro-tools">
            <button className={`compare-button ${compareMode ? 'active' : ''}`} onClick={openCompare} disabled={!previous}>
              <Icon name="diff" size={16} /> {compareMode ? 'Chiudi confronto' : 'Confronta snapshot'}
            </button>
            <div className="metric"><span>Host online</span><strong>{String(hosts.filter((item) => item.status !== 'offline').length).padStart(2, '0')}</strong><small>su {hosts.length} monitorati</small></div>
          </div>
        </div>

        {commandForm}

        {compareMode ? (
          <section className="compare-panel">
            <div className="section-heading">
              <div><p className="eyebrow">Confronto tra snapshot · {host.ip}</p><h2>Cosa è cambiato?</h2></div>
              <span className="selection-count">{compareIds.length}/2 selezionati</span>
            </div>
            <div className="compare-grid">
              {compared.map(({ snapshot, scan: item }, index) => {
                const other = compared[1 - index]?.scan
                const delta = index === 1 && other ? item.ports.length - other.ports.length : 0
                return (
                  <article className="compare-card" key={snapshot.id}>
                    <div className="compare-host"><span className={`status-dot ${item.status}`} /><strong>{formatDateTime(snapshot.takenAt)}</strong><small>{snapshot.id} · {snapshot.kind} · {PROFILE_LABEL[snapshot.profile]}</small></div>
                    <div className="compare-stat"><span>Stato</span><strong>{STATUS_PILL[item.status]}</strong><em className="neutral">{index === 0 ? 'prima' : 'dopo'}</em></div>
                    <div className="compare-stat"><span>Porte aperte</span><strong>{item.ports.length}</strong><em className={delta < 0 ? 'improved' : delta === 0 ? 'neutral' : ''}>{index === 1 && delta !== 0 ? `${delta > 0 ? '+' : ''}${delta}` : '—'}</em></div>
                    <div className="compare-stat"><span>Servizi web</span><strong>{item.ports.filter((port) => port.isWeb).length}</strong><em className="neutral">—</em></div>
                    <div className="compare-stat"><span>Latenza</span><strong>{formatLatency(item.latencyMs)}</strong><em className="neutral">—</em></div>
                  </article>
                )
              })}
              {compared.length < 2 && <div className="compare-empty">Seleziona due snapshot dalla barra laterale.</div>}
            </div>
            {compared.length === 2 && (
              <>
                <div className="diff-list">
                  {compareDiff ? <DiffLines diff={compareDiff} /> : <div className="compare-empty">Nessuna differenza tra i due snapshot: in questo caso Nikto e l&apos;LLM non vengono eseguiti.</div>}
                </div>
                {compareDiff && (
                  <p className="panel-note">
                    {compareOpened.length === 0
                      ? 'Solo porte chiuse o cambio di stato: lo storico viene aggiornato senza analisi approfondita.'
                      : compareOpened.some((port) => port.isWeb)
                        ? `Servizio web coinvolto (porta ${compareOpened.filter((port) => port.isWeb).map((port) => port.port).join(', ')}): la variazione attiva Nikto, poi la correlazione CVE e l'LLM.`
                        : 'Servizio non web: la variazione passa direttamente alla correlazione CVE e all\'LLM, senza Nikto.'}
                  </p>
                )}
                <div className="diff-legend"><span><b className="text-alta">+</b> aperta</span><span><b className="text-bassa">−</b> chiusa</span><span><b className="text-media">~</b> servizio modificato</span></div>
              </>
            )}
          </section>
        ) : (
          <section className="result-card">
            <header className="result-header">
              <div className="host-title">
                <span className="host-icon"><Icon name="server" size={18} /></span>
                <div>
                  <div><h2>{host.ip}{host.hostname ? ` · ${host.hostname}` : ''}</h2><span className={`live-pill ${scan.status}`}>{STATUS_PILL[scan.status]}</span></div>
                  <p>{host.role || 'Ruolo non indicato'} · {PROFILE_LABEL[latest.snapshot.profile]} · {scan.latencyMs == null ? 'nessuna risposta' : `${formatLatency(scan.latencyMs)} di latenza`}</p>
                </div>
              </div>
              <div className="result-actions">
                <button onClick={copyOutput}><Icon name="copy" size={16} /> {copied ? 'Copiato' : 'Copia output'}</button>
                <Link href={`/chiedi?su=${host.ip}`}><Icon name="sparkle" size={16} /> Chiedi al modello</Link>
                {incident && <Link href={`/incident?id=${incident.id}`}><Icon name="alert" size={16} /> {incident.id}</Link>}
              </div>
            </header>
            <div className="summary-row">
              <div><span>Stato</span><strong className={scan.status === 'online' ? 'good' : scan.status === 'warning' ? 'warn' : 'bad'}>{scan.status === 'offline' ? 'Host non raggiungibile' : 'Host attivo'}</strong></div>
              <div><span>Porte aperte</span><strong>{scan.ports.length}</strong></div>
              <div><span>Ultimo snapshot</span><strong>{formatDateTime(latest.snapshot.takenAt)} · {latest.snapshot.kind}</strong></div>
              <div><span>Ultima variazione</span><strong className={hostLastChange ? 'warn' : ''}>{hostLastChange ? formatDateTime(hostLastChange.takenAt) : 'Nessuna'}</strong></div>
            </div>
            <div className="insight-grid">
              <div className="parsed-results">
                <div className="section-heading compact">
                  <div><p className="eyebrow">Servizi rilevati</p><h2>Porte aperte</h2></div>
                  <span className="results-count">{scan.ports.length} risultati</span>
                </div>
                <div className="ports-table">
                  <div className="port-row table-head"><span>PORTA</span><span>SERVIZIO</span><span>VERSIONE</span><span>RISCHIO</span></div>
                  {scan.ports.length === 0 && <div className="port-row empty">Nessuna porta: l&apos;host non ha risposto all&apos;ultima scansione.</div>}
                  {scan.ports.map((port) => {
                    const isNew = diff?.added.some((item) => item.port === port.port)
                    const isChanged = diff?.changed.some((item) => item.after.port === port.port)
                    const check = checks.get(port.port)
                    return (
                      <div className="port-row" key={port.port}>
                        <span><strong>{port.port}</strong><small>/{port.protocol}</small></span>
                        <span>
                          {port.service}<small className="state-label">{port.state}</small>
                          {isNew && <em className="tag new">nuova</em>}
                          {isChanged && <em className="tag changed">modificata</em>}
                          {check?.nikto && <em className="tag nikto">nikto</em>}
                        </span>
                        <span className="version">{portVersion(port) || '—'}</span>
                        <span><RiskPill severity={check?.severity ?? null} status={check?.status ?? 'non analizzata'} /></span>
                      </div>
                    )
                  })}
                </div>
                {diff && (
                  <>
                    <p className="eyebrow" style={{ marginTop: 20 }}>Rispetto allo snapshot precedente</p>
                    <div className="diff-list" style={{ marginTop: 10 }}><DiffLines diff={diff} /></div>
                  </>
                )}
              </div>

              <aside className="security-panel">
                {niktoMissing && <NiktoNotice key={niktoMissing.id} incident={niktoMissing} onStarted={() => setNiktoRetries((count) => count + 1)} />}
                {neverAnalyzed.length > 0 && scan.status !== 'offline' && <BaselineNotice key={host.ip} ip={host.ip} ports={neverAnalyzed} onStarted={() => setNiktoRetries((count) => count + 1)} />}
                {unverified.length > 0 && !niktoMissing && (
                  <p className="retention-note" style={{ margin: '0 0 14px' }}>
                    <Icon name="alert" size={16} />
                    <span>Controlli incompleti ({unverified.length === 1 ? 'porta' : 'porte'} {unverified.join(', ')}): il database CVE era vuoto, quindi le vulnerabilità note non sono state controllate.</span>
                  </p>
                )}
                {incident ? (
                  <>
                    <div className="criticality">
                      <div>
                        <p className="eyebrow">Punteggio di criticità</p>
                        <strong className={`text-${riskUnknown ? 'media' : incident.severity}`}>{incident.score}<small>/100</small></strong>
                        <span className={`text-${riskUnknown ? 'media' : incident.severity}`}>{riskUnknown ? 'Rischio non verificato' : `Rischio ${SEVERITY_LABEL[incident.severity].toLowerCase()}`}</span>
                      </div>
                      <ScoreRing score={incident.score} />
                    </div>
                    <div className="advice-list">
                      <p className="eyebrow">Consigli dell&apos;LLM locale</p>
                      {incident.llm.mitigations.map((item) => (
                        <article key={item.title}>
                          <i className={`advice-dot ${item.level}`} />
                          <div><strong>{item.title}</strong><p>{item.text}</p></div>
                        </article>
                      ))}
                    </div>
                    <Link className="text-link" href={`/incident?id=${incident.id}`}>Apri il report completo <Icon name="arrow" size={14} /></Link>
                  </>
                ) : (
                  <>
                    <div className="criticality">
                      <div>
                        <p className="eyebrow">Punteggio di criticità</p>
                        <strong>—</strong>
                        <span>{analyzing.length > 0 ? 'Analisi in corso' : 'Nessun incident aperto'}</span>
                      </div>
                      <span className="host-icon"><Icon name="shield" size={20} /></span>
                    </div>
                    <p className="panel-note">
                      {analyzing.length > 0
                        ? `Analisi in corso (${analyzing.length === 1 ? 'porta' : 'porte'} ${analyzing.join(', ')}): l'esito arriva con il report dell'LLM.`
                        : neverAnalyzed.length > 0
                        ? "Il punteggio arriva dopo l'analisi delle porte."
                        : "Nessuna nuova porta o servizio modificato da analizzare: Nikto, la correlazione CVE e l'LLM non vengono eseguiti finché la configurazione dell'host resta invariata."}
                    </p>
                    {hostIncidents.length > 0 && (
                      <p className="panel-note">Incident già risolti su questo host: {hostIncidents.map((item) => <Link key={item.id} className="text-link" href={`/incident?id=${item.id}`}>{item.id} </Link>)}</p>
                    )}
                  </>
                )}
              </aside>
            </div>
            <button className="terminal-toggle" onClick={() => setTerminalOpen((value) => !value)} aria-expanded={terminalOpen}>
              <span><Icon name="terminal" size={15} /> Output grezzo (Nmap{rawNikto ? ' e Nikto' : ''})</span>
              <span>{terminalOpen ? 'Nascondi' : 'Mostra'} <i className={terminalOpen ? 'rotated' : ''}>⌄</i></span>
            </button>
            {terminalOpen && (
              <div className="terminal-wrap">
                <div className="terminal-bar">
                  <span><i className="red" /><i className="amber" /><i className="green" /></span>
                  <span className="terminal-tabs" role="tablist">
                    <button role="tab" aria-selected={terminalTab === 'nmap'} className={terminalTab === 'nmap' ? 'active' : ''} onClick={() => setTerminalTab('nmap')}>nmap</button>
                    <button role="tab" aria-selected={terminalTab === 'nikto'} className={terminalTab === 'nikto' ? 'active' : ''} onClick={() => setTerminalTab('nikto')} disabled={!rawNikto} title={rawNikto ? undefined : 'Nikto non eseguito su questo host'}>nikto</button>
                  </span>
                  <span>completato</span>
                </div>
                <pre className="terminal-output">
                  {output.split('\n').map((line, index) => (
                    <span key={index} className={/\bopen\b/.test(line) ? 'open-line' : line.startsWith('+ /') ? 'warn-line' : line.startsWith('Nmap scan') || line.startsWith('+ Target') ? 'highlight-line' : ''}>{line}{'\n'}</span>
                  ))}
                </pre>
              </div>
            )}
          </section>
        )}
        <footer className="page-footer"><span>CyberDash v0.1</span><span>Solo per reti autorizzate</span></footer>
      </div>
    </section>
  )
}
