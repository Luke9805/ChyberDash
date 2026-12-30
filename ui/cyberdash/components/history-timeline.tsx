'use client'

import Link from 'next/link'
import { useState } from 'react'
import type { HistoryEntry } from '@/lib/api'
import { countChanges } from '@/lib/diff'
import { formatDateTime, formatTime, PROFILE_LABEL } from '@/lib/format'
import type { Host } from '@/lib/types'
import { Icon } from './icon'
import { DiffLines, PipelineStrip, SeverityPill } from './ui'

const pluralize = (count: number) => `${count} modific${count === 1 ? 'a' : 'he'}`

export function HistoryTimeline({ entries, hosts, retentionDays }: { entries: HistoryEntry[]; hosts: Host[]; retentionDays: number }) {
  const [hostFilter, setHostFilter] = useState('tutti')
  const [onlyChanges, setOnlyChanges] = useState(false)
  const [expanded, setExpanded] = useState<string | null>(null)

  const visible = entries
    .map((entry) => ({ ...entry, hostDiffs: entry.diff.hosts.filter((diff) => hostFilter === 'tutti' || diff.ip === hostFilter) }))
    .filter((entry) => !onlyChanges || entry.hostDiffs.length > 0)

  const changes = entries.filter((entry) => entry.diff.hasChanges).length

  return (
    <div className="content">
      <div className="intro">
        <div>
          <p className="eyebrow">Memoria di stato · snapshot</p>
          <h1>Storico delle variazioni</h1>
          <p>Ogni scansione viene confrontata con la precedente; l&apos;analisi approfondita parte solo quando qualcosa cambia.</p>
        </div>
        <div className="intro-tools">
          <div className="metric"><span>Variazioni</span><strong>{String(changes).padStart(2, '0')}</strong><small>su {entries.length} snapshot</small></div>
        </div>
      </div>

      <div className="toolbar">
        <select value={hostFilter} onChange={(event) => setHostFilter(event.target.value)} aria-label="Filtra per host">
          <option value="tutti">Tutti gli host</option>
          {hosts.map((host) => <option key={host.ip} value={host.ip}>{host.ip}{host.hostname ? ` · ${host.hostname}` : ''}</option>)}
        </select>
        <button className={`compare-button ${onlyChanges ? 'active' : ''}`} onClick={() => setOnlyChanges((value) => !value)}>
          <Icon name="diff" size={16} /> {onlyChanges ? 'Mostra tutti gli snapshot' : 'Solo variazioni'}
        </button>
      </div>

      <div className="timeline">
        {visible.map((entry) => {
          const changed = entry.hostDiffs.length > 0
          const kind = entry.incident ? 'incident' : changed ? 'changed' : 'quiet'
          const open = expanded === entry.snapshot.id
          return (
            <article key={entry.snapshot.id} className={`timeline-entry ${kind}`}>
              <time dateTime={entry.snapshot.takenAt}>{formatTime(entry.snapshot.takenAt)}</time>
              <span className="timeline-dot" />
              <div className="timeline-card">
                <div className="timeline-head">
                  <div>
                    <strong>
                      {!entry.diff.fromId
                        ? 'Prima scansione · analizzate tutte le porte aperte'
                        : changed
                          ? `Variazione rilevata · ${pluralize(countChanges({ ...entry.diff, hosts: entry.hostDiffs }))}`
                          : 'Nessuna variazione · storico aggiornato'}
                    </strong>
                    <br />
                    <small>{entry.snapshot.id} · {formatDateTime(entry.snapshot.takenAt)} · {entry.snapshot.kind} · {PROFILE_LABEL[entry.snapshot.profile]} · {entry.snapshot.target}</small>
                  </div>
                  <div className="toolbar">
                    {/* Uno snapshot può generare più incident (uno per host con servizi nuovi). */}
                    {(entry.incidents ?? (entry.incident ? [entry.incident] : [])).map((incident) => (
                      <Link key={incident.id} className="text-link" href={`/incident?id=${incident.id}`}>
                        <SeverityPill level={incident.severity} /> {incident.id}
                      </Link>
                    ))}
                    <button className="mini-button" onClick={() => setExpanded(open ? null : entry.snapshot.id)} aria-label="Mostra la pipeline" aria-expanded={open} style={{ width: 'auto', padding: '0 8px', fontSize: 10 }}>
                      {open ? 'Nascondi' : 'Pipeline'}
                    </button>
                  </div>
                </div>
                {changed && <div className="diff-list">{entry.hostDiffs.map((diff) => <DiffLines key={diff.ip} diff={diff} showHost />)}</div>}
                {open && <PipelineStrip run={entry.pipeline} />}
              </div>
            </article>
          )
        })}
        {visible.length === 0 && <div className="compare-empty">Nessuno snapshot corrisponde ai filtri.</div>}
      </div>

      <p className="retention-note">
        <Icon name="lock" size={15} />
        Lo storico contiene solo metadati tecnici (IP, porte, versioni dei servizi). I dati più vecchi di {retentionDays} giorni vengono cancellati automaticamente.
      </p>
      <footer className="page-footer"><span>CyberDash v0.1</span><span>Solo per reti autorizzate</span></footer>
    </div>
  )
}
