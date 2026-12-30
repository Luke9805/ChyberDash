import Link from 'next/link'
import { ActiveScans } from '@/components/active-scans'
import { Icon } from '@/components/icon'
import { DiffLines, hostCheck, PipelineStrip, RiskPill, ScoreRing, SeverityPill } from '@/components/ui'
import { getHistory, getHosts, getIncidents, getSettings } from '@/lib/api'
import { formatDateTime, formatTime } from '@/lib/format'
import { SEVERITY_ORDER, severityRank } from '@/lib/severity'

/** Installazione nuova: nessuno snapshot ancora salvato. */
function FirstRun({ subnets, intervalMin }: { subnets: string[]; intervalMin: number }) {
  const steps = [
    { done: subnets.length > 0, title: 'Autorizza le sottoreti da monitorare', text: subnets.length ? `Autorizzate: ${subnets.join(', ')}.` : 'Di default nessuna rete viene scansionata. Indica le sottoreti in notazione CIDR nelle Impostazioni.', href: '/impostazioni', link: 'Impostazioni' },
    { done: false, title: 'Attendi la prima scansione periodica', text: `scanner-nmap parte subito dopo il salvataggio e poi ripete la scansione ogni ${intervalMin} minuti. La prima volta controlla tutte le porte aperte.`, href: '/scansioni', link: 'Oppure avvia una scansione manuale' },
    { done: false, title: 'Ricevi gli incident', text: 'Le porte aperte della prima scansione, e poi ogni servizio nuovo o modificato, passano da Nikto (se web), dalla correlazione CVE e dall\'LLM locale.', href: '/incident', link: 'Incident' },
  ]
  return (
    <div className="content">
      <div className="intro">
        <div>
          <p className="eyebrow">Primo avvio</p>
          <h1>Panoramica</h1>
          <p>Non c&apos;è ancora nessuna scansione salvata.</p>
        </div>
      </div>
      <ActiveScans />
      <section className="panel">
        <div className="panel-head"><div><p className="eyebrow">Per iniziare</p><h2>Tre passi</h2></div></div>
        <div className="panel-body">
          <ol className="steps">
            {steps.map((step) => (
              <li key={step.title}>
                <div>
                  <strong>{step.done ? '✓ ' : ''}{step.title}</strong>
                  <p>{step.text} <Link className="text-link" href={step.href}>{step.link} <Icon name="arrow" size={14} /></Link></p>
                </div>
              </li>
            ))}
          </ol>
        </div>
      </section>
    </div>
  )
}

export default async function OverviewPage() {
  const [hosts, incidents, history, settings] = await Promise.all([getHosts(), getIncidents(), getHistory(), getSettings()])

  const [latest] = history
  if (!latest) return <FirstRun subnets={settings.targetSubnets} intervalMin={settings.intervalMin} />

  // La prossima scansione periodica parte un intervallo dopo l'ultima periodica (le manuali non spostano il calendario).
  const lastPeriodic = history.find((entry) => entry.snapshot.kind === 'periodica')
  const nextScan = settings.targetSubnets.length && lastPeriodic
    ? formatTime(new Date(Date.parse(lastPeriodic.snapshot.takenAt) + settings.intervalMin * 60_000).toISOString())
    : '—'
  const online = hosts.filter((host) => host.status !== 'offline').length
  const openPorts = hosts.reduce((sum, host) => sum + host.ports.length, 0)
  const open = incidents
    .filter((incident) => incident.status !== 'risolto')
    .sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || b.score - a.score)
  const recentChanges = history.filter((entry) => entry.diff.hasChanges).slice(0, 3)

  return (
    <div className="content">
      <div className="intro">
        <div>
          <p className="eyebrow">Stato della rete</p>
          <h1>Panoramica</h1>
          <p>{settings.targetSubnets.join(', ') || 'Nessuna sottorete autorizzata'} · scansione periodica ogni {settings.intervalMin} minuti</p>
        </div>
        <div className="intro-tools">
          <Link className="compare-button" href="/scansioni"><Icon name="play" size={16} /> Scansione manuale</Link>
          <div className="metric"><span>Prossima scansione</span><strong>{nextScan}</strong><small>Nmap -sV</small></div>
        </div>
      </div>

      <ActiveScans />

      <section className="kpi-row">
        <div className="kpi">
          <span>Host monitorati</span>
          <strong className="accent">{String(online).padStart(2, '0')}<small style={{ fontSize: 14, color: '#59645f' }}> / {hosts.length}</small></strong>
          <small>{hosts.length - online} offline</small>
        </div>
        <div className="kpi">
          <span>Porte aperte</span>
          <strong>{openPorts}</strong>
          <small>su {online} host raggiungibili</small>
        </div>
        <div className="kpi">
          <span>Incident aperti</span>
          <strong className={open.length ? 'danger' : 'accent'}>{open.length}</strong>
          <div className="kpi-breakdown">
            {[...SEVERITY_ORDER].reverse().map((level) => {
              const count = open.filter((incident) => incident.severity === level).length
              return count ? <span key={level}><SeverityPill level={level} /> ×{count}</span> : null
            })}
            {!open.length && <small>Nessun problema aperto</small>}
          </div>
        </div>
        <div className="kpi">
          <span>Ultima scansione</span>
          <strong>{formatTime(latest.snapshot.takenAt)}</strong>
          <small>{latest.diff.hasChanges ? 'Variazioni rilevate' : 'Nessuna variazione · storico aggiornato'}</small>
        </div>
      </section>

      <section className="panel">
        <div className="panel-head">
          <div><p className="eyebrow">Ultima esecuzione · {latest.snapshot.id}</p><h2>Pipeline di analisi</h2></div>
          <Link className="text-link" href="/storico">Storico completo <Icon name="arrow" size={14} /></Link>
        </div>
        <div className="panel-body"><PipelineStrip run={latest.pipeline} /></div>
      </section>

      <div className="overview-grid" style={{ marginTop: 18 }}>
        <div>
          <section className="panel">
            <div className="panel-head">
              <div><p className="eyebrow">Da gestire</p><h2>Incident che richiedono attenzione</h2></div>
              <Link className="text-link" href="/incident">Tutti gli incident <Icon name="arrow" size={14} /></Link>
            </div>
            {open.length === 0 && <p className="popover-empty" style={{ padding: 18 }}>Nessun incident aperto.</p>}
            {open.map((incident) => (
              <Link key={incident.id} href={`/incident?id=${incident.id}`} className="incident-row">
                <ScoreRing score={incident.score} />
                <div>
                  <strong>{incident.title}</strong>
                  <small><span className="mono">{incident.host}:{incident.ports.join(',')}</span>{incident.hostname && ` · ${incident.hostname}`} · {incident.id} · {incident.llm.mitigations[0]?.title}</small>
                </div>
                <SeverityPill level={incident.severity} />
                <Icon name="chevron" size={15} />
              </Link>
            ))}
          </section>

          <section className="panel">
            <div className="panel-head">
              <div><p className="eyebrow">Confronto tra snapshot</p><h2>Ultime variazioni rilevate</h2></div>
            </div>
            <div className="panel-body">
              {recentChanges.length === 0 && <p className="popover-empty">Nessuna variazione rispetto alla baseline.</p>}
              {recentChanges.map((entry) => (
                <div key={entry.snapshot.id} style={{ marginBottom: 14 }}>
                  <div className="timeline-head">
                    <small>{formatDateTime(entry.snapshot.takenAt)} · {entry.snapshot.id}</small>
                    <span>{(entry.incidents ?? (entry.incident ? [entry.incident] : [])).map((incident) => <Link key={incident.id} className="text-link" href={`/incident?id=${incident.id}`}>{incident.id} </Link>)}</span>
                  </div>
                  <div className="diff-list" style={{ marginTop: 8 }}>
                    {entry.diff.hosts.map((diff) => <DiffLines key={diff.ip} diff={diff} showHost />)}
                  </div>
                </div>
              ))}
            </div>
          </section>
        </div>

        <section className="panel">
          <div className="panel-head">
            <div><p className="eyebrow">Ultimo snapshot</p><h2>Host</h2></div>
            <Link className="text-link" href="/scansioni">Dettagli <Icon name="arrow" size={14} /></Link>
          </div>
          <div className="panel-body" style={{ paddingTop: 6, paddingBottom: 6 }}>
            {hosts.map((host) => (
              <Link key={host.ip} href={`/scansioni?host=${host.ip}`} className="host-row">
                <span className={`status-dot ${host.status}`} />
                <span>
                  <strong>{host.ip}</strong>{host.hostname ? ` · ${host.hostname}` : ''}
                  <br />
                  <small>{host.status === 'offline' ? `Offline · visto il ${formatDateTime(host.lastSeen)}` : `${host.ports.length} porte aperte${host.role ? ` · ${host.role}` : ''}`}</small>
                </span>
                <RiskPill severity={host.maxSeverity} status={hostCheck(host)} />
              </Link>
            ))}
          </div>
        </section>
      </div>

      <footer className="page-footer"><span>CyberDash v0.1 · elaborazione interamente locale</span><span>Solo per reti autorizzate</span></footer>
    </div>
  )
}
