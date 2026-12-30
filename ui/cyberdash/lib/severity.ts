import type { Severity } from './types'

export const SEVERITY_ORDER: Severity[] = ['bassa', 'media', 'alta', 'critica']

export const SEVERITY_LABEL: Record<Severity, string> = {
  critica: 'Critica',
  alta: 'Alta',
  media: 'Media',
  bassa: 'Bassa',
}

export function severityRank(level: Severity): number {
  return SEVERITY_ORDER.indexOf(level)
}

/** Fasce CVSS v3: ≥9 critica, ≥7 alta, ≥4 media, altrimenti bassa. */
export function severityFromCvss(cvss: number): Severity {
  if (cvss >= 9) return 'critica'
  if (cvss >= 7) return 'alta'
  if (cvss >= 4) return 'media'
  return 'bassa'
}

/** Il punteggio di criticità (0-100) usa le stesse fasce del CVSS ×10. */
export function severityFromScore(score: number): Severity {
  return severityFromCvss(score / 10)
}

export function maxSeverity(levels: Severity[]): Severity | null {
  if (levels.length === 0) return null
  return levels.reduce((max, level) => (severityRank(level) > severityRank(max) ? level : max))
}

/** RS-3.3: la notifica parte solo se la gravità raggiunge la soglia configurata. */
export function exceedsThreshold(level: Severity, threshold: Severity): boolean {
  return severityRank(level) >= severityRank(threshold)
}
