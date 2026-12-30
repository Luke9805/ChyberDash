// Modello di dominio di CyberDash.
// Rispecchia il flusso descritto nella relazione:
// Nmap periodico → confronto snapshot → Nikto (solo servizi web) → CVE → LLM locale → notifica.

export type HostStatus = 'online' | 'warning' | 'offline'
export type Severity = 'critica' | 'alta' | 'media' | 'bassa'
export type IncidentStatus = 'aperto' | 'in analisi' | 'risolto'
export type ScanKind = 'periodica' | 'manuale'
export type ScanProfile = 'rapida' | 'servizi' | 'completa'

export type Port = {
  port: number
  protocol: 'tcp' | 'udp'
  state: 'open' | 'filtered'
  service: string
  product: string
  version: string
  /** Servizio HTTP/HTTPS: abilita la scansione mirata con Nikto (RS-1.4). */
  isWeb: boolean
}

export type Host = {
  ip: string
  hostname?: string
  role: string
}

/** Risultato Nmap per un singolo host all'interno di uno snapshot. */
export type HostScan = {
  ip: string
  status: HostStatus
  latencyMs: number | null
  ports: Port[]
}

/** Fotografia della rete salvata a ogni scansione (RS-1.2). */
export type Snapshot = {
  id: string
  takenAt: string // ISO 8601
  kind: ScanKind
  profile: ScanProfile
  target: string
  durationS: number
  hosts: HostScan[]
}

export type PortChange = { before: Port; after: Port }

export type HostDiff = {
  ip: string
  added: Port[]
  removed: Port[]
  changed: PortChange[]
  statusChange?: { before: HostStatus; after: HostStatus }
}

export type SnapshotDiff = {
  fromId: string | null
  toId: string
  hosts: HostDiff[]
  hasChanges: boolean
}

export type NiktoFinding = {
  id: string
  port: number
  path: string
  description: string
  reference?: string
}

export type CveMatch = {
  cveId: string
  cvss: number
  severity: Severity
  product: string
  version: string
  summary: string
  /** Prima versione non vulnerabile secondo NVD, se nota. */
  fixedVersion?: string
  /** Debian, Raspbian o Ubuntu: il servizio è un pacchetto della distribuzione. */
  distro?: string | null
  /** Minore secondo Debian: nel punteggio pesa meno del suo CVSS. */
  minor: boolean
}

export type Mitigation = {
  level: Severity
  title: string
  text: string
}

/** Report prodotto dal modello locale via Ollama (RS-2.4). */
export type LlmReport = {
  model: string
  generatedAt: string
  durationS: number
  riskDescription: string
  mitigations: Mitigation[]
}

/** Pacchetto "incident" generato dal backend e valutato dall'LLM (RS-2.3). */
export type Incident = {
  id: string
  createdAt: string
  snapshotId: string
  host: string
  hostname?: string | null
  ports: number[]
  title: string
  severity: Severity
  score: number
  status: IncidentStatus
  niktoRun: boolean
  /** "non previsto": nessun servizio web. "parziale": solo alcune porte controllate. */
  niktoStatus: 'non previsto' | 'in attesa' | 'completato' | 'parziale' | 'interrotto' | 'fallito'
  nikto: NiktoFinding[]
  rawNikto?: string
  cves: CveMatch[]
  /** CVE della stessa versione, già corrette o non rilevanti nel pacchetto Debian installato. */
  cvesExcluded: string[]
  /** false: database CVE vuoto, le CVE non sono state controllate. Assente negli incident più vecchi. */
  cveChecked?: boolean | null
  llm: LlmReport
  notified: boolean
  /** Quando è partita la notifica email (RS-3.3). */
  notifiedAt?: string | null
  /** Perché la notifica non è (ancora) partita: SMTP non configurato, server irraggiungibile... */
  notifyError?: string | null
}

export type StageName = 'Nmap' | 'Confronto' | 'Nikto' | 'CVE' | 'LLM' | 'Notifica'
export type StageStatus = 'ok' | 'saltata' | 'in corso' | 'in risposta' | 'errore'

export type PipelineStage = {
  name: StageName
  status: StageStatus
  note: string
}

/** Incident ancora in analisi: a che punto sono Nikto, CVE e LLM. */
export type IncidentAnalysis = {
  id: string
  host: string
  hostname?: string | null
  title: string
  stages: PipelineStage[]
}

export type PipelineRun = {
  snapshotId: string
  stages: PipelineStage[]
}

export type ScanJobStatus = 'in coda' | 'in corso' | 'completata' | 'fallita' | 'interrotta'

/** Scansione manuale accodata dalla dashboard: asincrona, lo stato si segue finché non è importata. */
export type ScanJob = {
  id: string
  target: string
  profile: ScanProfile
  status: ScanJobStatus
  /** Snapshot creato, quando la scansione è completata. */
  snapshotId?: string | null
}

/** Scansione in corso o in coda, di qualunque tipo (riquadro "Scansioni in corso"). */
export type ActiveScan = {
  id: string
  scanner: 'nmap' | 'nikto'
  kind: ScanKind | 'nikto'
  target: string
  /** Assente per Nikto. */
  profile?: ScanProfile | null
  status: 'in coda' | 'in corso'
  /** Percentuale stimata; null finché lo scanner non ne fornisce una. */
  progress?: number | null
  phase?: string | null
  startedAt?: string | null
  /** Blocco richiesto, lo scanner non l'ha ancora eseguito. */
  stopping: boolean
}

/** Database CVE offline, con l'avanzamento dell'eventuale aggiornamento. */
export type CveStatus = {
  count: number
  updatedAt?: string | null
  /** false: manca qualche annata. */
  complete: boolean
  status: 'fermo' | 'in corso' | 'annullamento'
  /** Annata in importazione, oppure "modified" (modifiche recenti). */
  currentFeed?: string | null
  done: number
  total: number
  /** Perché l'ultimo aggiornamento non è riuscito. */
  error?: string | null
}

export type CveCheck = {
  available: boolean
  sizeBytes: number
}

/** Modello di Ollama nella pagina Impostazioni. */
export type OllamaModel = {
  name: string
  description: string
  /** Spazio occupato, o dimensione del download se non è ancora scaricato. */
  sizeBytes?: number | null
  status: 'scaricato' | 'non scaricato' | 'in download' | 'in verifica' | 'annullamento'
  inUse: boolean
  progress?: number | null
  downloadedBytes?: number | null
  /** Perché l'ultimo download non è riuscito. */
  error?: string | null
}

export type NotifyChannel = 'email' | 'telegram' | 'webhook'

export type Settings = {
  intervalMin: number
  targetSubnets: string[]
  notifyThreshold: Severity
  notifyChannel: NotifyChannel
  notifyTarget: string
  ollamaModel: string
  retentionDays: number
}

export type EngineStatus = {
  container: string
  status: 'attivo' | 'in attesa' | 'da configurare' | 'arrestato'
  detail: string
}

/** Cosa si sa davvero di una porta aperta: senza incident non vuol dire sicura. */
export type PortCheck = {
  port: number
  /** "non analizzata": mai passata dai controlli. "non verificata": Nikto interrotto o fallito, o database CVE vuoto. */
  status: 'verificata' | 'in analisi' | 'non verificata' | 'non analizzata'
  nikto: boolean
  severity: Severity | null
}

/** Vista sintetica di un host nell'ultimo snapshot. */
export type HostOverview = Host & HostScan & {
  lastSeen: string
  openIncidents: number
  maxSeverity: Severity | null
  portChecks: PortCheck[]
}
