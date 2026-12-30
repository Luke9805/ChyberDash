// Piccoli componenti di presentazione condivisi tra le pagine.
import type { CSSProperties } from 'react'
import { SEVERITY_LABEL, severityFromScore } from '@/lib/severity'
import type { HostDiff, HostOverview, PipelineRun, PortCheck, Severity } from '@/lib/types'
import { portVersion } from '@/lib/format'

export function SeverityPill({ level }: { level: Severity | null }) {
  if (!level) return <i className="risk-pill neutral">Nessuno</i>
  return <i className={`risk-pill ${level}`}>{SEVERITY_LABEL[level]}</i>
}

const CHECK_TITLE: Record<PortCheck['status'], string> = {
  verificata: 'Tutti i controlli previsti sono stati eseguiti',
  'in analisi': 'Analisi non ancora finita',
  'non verificata': 'Controlli incompleti: Nikto interrotto o fallito, oppure database CVE vuoto',
  'non analizzata': 'Presente dalla prima scansione: si analizzano solo le porte nuove o modificate',
}

/** Un controllo mancante conta solo se non è già emerso un rischio almeno medio. */
export function isUnverified(severity: Severity | null, status: PortCheck['status']): boolean {
  return status === 'non verificata' && (severity === null || severity === 'bassa')
}

/** Rischio di una porta o di un host: senza controlli completi non si mostra "Bassa" o "Nessuno". */
export function RiskPill({ severity, status }: { severity: Severity | null; status: PortCheck['status'] }) {
  if (isUnverified(severity, status)) return <i className="risk-pill media" title={CHECK_TITLE[status]}>Non verificata</i>
  if (severity || status === 'verificata') return <SeverityPill level={severity} />
  return <i className="risk-pill neutral" title={CHECK_TITLE[status]}>{status}</i>
}

/** Stato dei controlli di un host: quello della porta messa peggio. */
export function hostCheck(host: HostOverview): PortCheck['status'] {
  const order = ['non verificata', 'in analisi', 'non analizzata'] as const
  return order.find((status) => host.portChecks.some((check) => check.status === status)) ?? 'verificata'
}

export function ScoreRing({ score, large = false }: { score: number; large?: boolean }) {
  const level = severityFromScore(score)
  const color = { critica: '#ff6b6b', alta: '#ee8989', media: '#e2ad65', bassa: '#63eaa2' }[level]
  return (
    <div className={`score-ring ${large ? 'lg' : ''}`} style={{ '--value': score, '--ring': color } as CSSProperties} role="img" aria-label={`Punteggio di criticità ${score} su 100`}>
      <span>{score}</span>
    </div>
  )
}

const STAGE_ICON = { ok: '✓', saltata: '–', 'in corso': '…', 'in risposta': '✎', errore: '!' } as const

/** Le sei fasi della pipeline CyberDash con il loro esito. */
export function PipelineStrip({ run }: { run: Pick<PipelineRun, 'stages'> }) {
  return (
    <div className="pipeline" aria-label="Fasi della pipeline">
      {run.stages.map((stage) => (
        <div key={stage.name} className={`pipeline-stage ${stage.status.replace(' ', '-')}`} title={`${stage.name}: ${stage.status} — ${stage.note}`}>
          <strong><span className="stage-icon">{STAGE_ICON[stage.status]}</span>{stage.name}</strong>
          <small>{stage.note}</small>
        </div>
      ))}
    </div>
  )
}

const STATUS_LABEL = { online: 'online', warning: 'attenzione', offline: 'offline' } as const

/** Righe di variazione di un host: + aperta, − chiusa, ~ modificata. */
export function DiffLines({ diff, showHost = false }: { diff: HostDiff; showHost?: boolean }) {
  const prefix = showHost ? `${diff.ip} · ` : ''
  return (
    <>
      {diff.statusChange && (
        <div className="diff-line status">
          <b>●</b><strong>{showHost ? diff.ip : 'host'}</strong>
          <span>Stato: {STATUS_LABEL[diff.statusChange.before]} → {STATUS_LABEL[diff.statusChange.after]}</span>
        </div>
      )}
      {diff.added.map((port) => (
        <div className="diff-line added" key={`a${port.port}`}>
          <b>+</b><strong>{port.port}/{port.protocol}</strong>
          <span>{prefix}Nuova porta aperta · {port.service} · {portVersion(port)}</span>
        </div>
      ))}
      {diff.changed.map(({ before, after }) => (
        <div className="diff-line changed" key={`c${after.port}`}>
          <b>~</b><strong>{after.port}/{after.protocol}</strong>
          <span>{prefix}{portVersion(before)} → {portVersion(after)}</span>
        </div>
      ))}
      {diff.removed.map((port) => (
        <div className="diff-line removed" key={`r${port.port}`}>
          <b>−</b><strong>{port.port}/{port.protocol}</strong>
          <span>{prefix}Porta chiusa · {port.service}</span>
        </div>
      ))}
    </>
  )
}
