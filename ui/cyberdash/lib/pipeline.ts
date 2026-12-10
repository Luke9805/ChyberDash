import { countChanges } from './diff'
import { exceedsThreshold, SEVERITY_LABEL } from './severity'
import type { Incident, PipelineRun, Severity, Snapshot, SnapshotDiff } from './types'

/**
 * Ricostruisce lo stato delle fasi della pipeline per uno snapshot,
 * seguendo le regole RS-1.3 (nessuna variazione → stop) e RS-1.4 (Nikto solo su servizi web).
 */
export function buildPipeline(snapshot: Snapshot, diff: SnapshotDiff, incident: Incident | undefined, threshold: Severity): PipelineRun {
  const hostCount = snapshot.hosts.length
  const nmap = { name: 'Nmap', status: 'ok', note: `${hostCount} host · ${snapshot.durationS.toFixed(1)} s` } as const

  if (!diff.hasChanges) {
    return {
      snapshotId: snapshot.id,
      stages: [
        nmap,
        { name: 'Confronto', status: 'ok', note: diff.fromId ? 'Nessuna variazione' : 'Snapshot iniziale' },
        { name: 'Nikto', status: 'saltata', note: 'Storico aggiornato' },
        { name: 'CVE', status: 'saltata', note: '—' },
        { name: 'LLM', status: 'saltata', note: '—' },
        { name: 'Notifica', status: 'saltata', note: '—' },
      ],
    }
  }

  const opened = diff.hosts.flatMap((host) => [...host.added, ...host.changed.map((change) => change.after)])
  const webPorts = opened.filter((port) => port.isWeb)
  const changes = countChanges(diff)

  if (opened.length === 0) {
    return {
      snapshotId: snapshot.id,
      stages: [
        nmap,
        { name: 'Confronto', status: 'ok', note: `${changes} variazion${changes === 1 ? 'e' : 'i'}` },
        { name: 'Nikto', status: 'saltata', note: 'Solo porte chiuse o host offline' },
        { name: 'CVE', status: 'saltata', note: 'Nessun nuovo servizio' },
        { name: 'LLM', status: 'saltata', note: '—' },
        { name: 'Notifica', status: 'saltata', note: '—' },
      ],
    }
  }

  return {
    snapshotId: snapshot.id,
    stages: [
      nmap,
      { name: 'Confronto', status: 'ok', note: `${changes} variazion${changes === 1 ? 'e' : 'i'}` },
      webPorts.length
        ? { name: 'Nikto', status: 'ok', note: `Porta ${webPorts.map((port) => port.port).join(', ')}${incident ? ` · ${incident.nikto.length} rilievi` : ''}` }
        : { name: 'Nikto', status: 'saltata', note: 'Non web → CVE diretto' },
      { name: 'CVE', status: 'ok', note: incident ? `${incident.cves.length} CVE correlate` : 'In corso' },
      incident
        ? { name: 'LLM', status: 'ok', note: `${incident.llm.durationS.toFixed(0)} s · ${incident.id}` }
        : { name: 'LLM', status: 'in corso', note: 'In coda su Ollama' },
      incident
        ? exceedsThreshold(incident.severity, threshold)
          ? { name: 'Notifica', status: 'ok', note: `Inviata (soglia ${SEVERITY_LABEL[threshold].toLowerCase()})` }
          : { name: 'Notifica', status: 'saltata', note: 'Sotto soglia' }
        : { name: 'Notifica', status: 'saltata', note: '—' },
    ],
  }
}
