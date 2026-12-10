// Dati dimostrativi coerenti tra loro, usati finché il backend Python non espone le sue API.
// Scenario: rete 192.168.1.0/24 scansionata ogni 30 minuti il 10/12/2026.

import type { EngineStatus, Host, HostScan, Incident, Port, Settings, Snapshot } from './types'

export const hosts: Host[] = [
  { ip: '192.168.1.1', hostname: 'gateway', role: 'Router / gateway' },
  { ip: '192.168.1.10', hostname: 'srv-web', role: 'Server web interno' },
  { ip: '192.168.1.20', hostname: 'nas', role: 'Storage di rete' },
  { ip: '192.168.1.35', hostname: 'stampante-2p', role: 'Stampante di rete' },
  { ip: '192.168.1.50', hostname: 'dev-laptop', role: 'Postazione sviluppo' },
]

const p = (port: number, service: string, product: string, version: string, isWeb = false): Port => ({
  port, protocol: 'tcp', state: 'open', service, product, version, isWeb,
})

/** Porte aperte di ciascun host in funzione dell'indice dello snapshot (0 = più vecchio). */
function hostScanAt(ip: string, i: number): HostScan {
  switch (ip) {
    case '192.168.1.1': {
      const ports = [p(53, 'domain', 'dnsmasq', '2.89'), p(80, 'http', 'lighttpd', '1.4.69', true), p(443, 'https', 'lighttpd', '1.4.69', true)]
      if (i === 1 || i === 2) ports.splice(1, 0, p(23, 'telnet', 'BusyBox telnetd', '1.36.1'))
      return { ip, status: 'online', latencyMs: 1.2, ports }
    }
    case '192.168.1.10': {
      const ports = [p(22, 'ssh', 'OpenSSH', '9.6p1'), p(80, 'http', 'nginx', '1.24.0', true), p(443, 'https', 'nginx', '1.24.0', true)]
      if (i >= 5) ports.push(p(8080, 'http-proxy', 'Node.js Express', '4.18.2', true))
      return { ip, status: 'online', latencyMs: 2.1, ports }
    }
    case '192.168.1.20': {
      const ports = [p(22, 'ssh', 'OpenSSH', '9.2p1'), p(139, 'netbios-ssn', 'Samba smbd', '4.15.2')]
      if (i >= 7) ports.push(p(445, 'microsoft-ds', 'Samba smbd', '4.15.2'))
      return { ip, status: 'online', latencyMs: 3.4, ports }
    }
    case '192.168.1.35':
      return { ip, status: 'online', latencyMs: 6.8, ports: [p(80, 'http', 'Embedded web server', '1.0', true), p(631, 'ipp', 'CUPS', '2.4'), p(9100, 'jetdirect', 'raw printing', '')] }
    default:
      return i <= 3
        ? { ip, status: 'online', latencyMs: 4.9, ports: [p(22, 'ssh', 'OpenSSH', '9.7p1'), p(3000, 'http', 'Node.js', '22.11', true)] }
        : { ip, status: 'offline', latencyMs: null, ports: [] }
  }
}

const SNAPSHOT_COUNT = 9
const FIRST_SNAPSHOT = Date.UTC(2026, 11, 10, 9, 30) // 10/12/2026 10:30 ora italiana

export const snapshots: Snapshot[] = Array.from({ length: SNAPSHOT_COUNT }, (_, i) => ({
  id: `S-${110 + i}`,
  takenAt: new Date(FIRST_SNAPSHOT + i * 30 * 60_000).toISOString(),
  kind: 'periodica' as const,
  profile: 'servizi' as const,
  target: '192.168.1.0/24',
  durationS: [41.8, 43.1, 42.6, 42.2, 38.9, 40.4, 39.7, 41.5, 39.2][i],
  hosts: hosts.map((host) => hostScanAt(host.ip, i)),
})).reverse() // il più recente per primo

export const incidents: Incident[] = [
  {
    id: 'INC-0042',
    createdAt: '2026-12-10T13:01:12Z',
    snapshotId: 'S-117',
    host: '192.168.1.20',
    ports: [445],
    title: 'Samba esposto su 445 con versione vulnerabile',
    severity: 'critica',
    score: 91,
    status: 'aperto',
    niktoRun: false,
    nikto: [],
    cves: [
      {
        cveId: 'CVE-2021-44142',
        cvss: 9.9,
        severity: 'critica',
        product: 'Samba smbd',
        version: '4.15.2',
        summary: 'Lettura/scrittura fuori dai limiti nel modulo vfs_fruit: può consentire l\'esecuzione di codice remoto come root.',
      },
    ],
    llm: {
      model: 'llama3.1:8b-instruct-q4_K_M',
      generatedAt: '2026-12-10T13:01:49Z',
      durationS: 37.2,
      riskDescription:
        'Sul NAS è stata aperta la porta 445 (SMB). Il servizio Samba 4.15.2 rientra nelle versioni colpite da CVE-2021-44142: se il modulo vfs_fruit è attivo, un utente con accesso in scrittura a una condivisione può eseguire codice con privilegi di root. Trattandosi di uno storage con dati aziendali, l\'impatto è elevato.',
      mitigations: [
        { level: 'critica', title: 'Aggiornare Samba', text: 'Installare Samba 4.15.5 o successiva. È la sola correzione definitiva.' },
        { level: 'alta', title: 'Disattivare vfs_fruit', text: 'Nell\'attesa dell\'aggiornamento, rimuovere "fruit" da "vfs objects" in smb.conf e riavviare smbd.' },
        { level: 'media', title: 'Limitare l\'accesso SMB', text: 'Consentire la porta 445 solo dalla VLAN degli uffici e rivedere chi ha permessi di scrittura.' },
      ],
    },
    notified: true,
  },
  {
    id: 'INC-0041',
    createdAt: '2026-12-10T12:02:40Z',
    snapshotId: 'S-115',
    host: '192.168.1.10',
    ports: [8080],
    title: 'Nuova applicazione Express raggiungibile su 8080',
    severity: 'alta',
    score: 72,
    status: 'in analisi',
    niktoRun: true,
    nikto: [
      { id: 'N-1', port: 8080, path: '/', description: 'Header X-Powered-By rivela la tecnologia: Express.', reference: '999986' },
      { id: 'N-2', port: 8080, path: '/', description: 'Header anti-clickjacking X-Frame-Options assente.', reference: '999957' },
      { id: 'N-3', port: 8080, path: '/admin/', description: 'Directory di amministrazione accessibile senza autenticazione.', reference: '3233' },
      { id: 'N-4', port: 8080, path: '/.env', description: 'File di configurazione .env scaricabile: potrebbe contenere segreti.', reference: '999103' },
    ],
    rawNikto: `- Nikto v2.5.0
---------------------------------------------------------------------------
+ Target IP:          192.168.1.10
+ Target Hostname:    srv-web
+ Target Port:        8080
+ Start Time:         2026-12-10 13:01:58 (GMT1)
---------------------------------------------------------------------------
+ Server: No banner retrieved
+ /: Retrieved x-powered-by header: Express.
+ /: The anti-clickjacking X-Frame-Options header is not present.
+ /: The X-Content-Type-Options header is not set.
+ /admin/: Admin directory found, no authentication required.
+ /.env: Environment file found. May contain credentials.
+ 8102 requests: 0 error(s) and 5 item(s) reported on remote host
+ End Time:           2026-12-10 13:02:31 (GMT1) (33 seconds)
---------------------------------------------------------------------------
+ 1 host(s) tested`,
    cves: [
      {
        cveId: 'CVE-2024-29041',
        cvss: 6.1,
        severity: 'media',
        product: 'Express',
        version: '4.18.2',
        summary: 'Open redirect tramite URL malformati in res.location() e res.redirect().',
      },
      {
        cveId: 'CVE-2024-43796',
        cvss: 5.0,
        severity: 'media',
        product: 'Express',
        version: '4.18.2',
        summary: 'XSS tramite res.redirect() con input non fidato.',
      },
    ],
    llm: {
      model: 'llama3.1:8b-instruct-q4_K_M',
      generatedAt: '2026-12-10T12:03:18Z',
      durationS: 41.6,
      riskDescription:
        'Su srv-web è comparso un nuovo servizio Node.js/Express sulla porta 8080. Le CVE note sono di gravità media, ma Nikto ha trovato un file .env scaricabile e un pannello /admin/ senza autenticazione: insieme possono esporre credenziali e permettere modifiche non autorizzate. Probabilmente si tratta di un ambiente di test lasciato esposto.',
      mitigations: [
        { level: 'alta', title: 'Bloccare /.env e /admin/', text: 'Rimuovere il file .env dalla directory servita e proteggere /admin/ con autenticazione. Ruotare le credenziali presenti nel file.' },
        { level: 'alta', title: 'Limitare la porta 8080', text: 'Se il servizio non deve essere pubblico, vincolarlo a 127.0.0.1 o filtrarlo sul firewall.' },
        { level: 'media', title: 'Aggiornare Express', text: 'Portare Express alla 4.20.0 o successiva e disattivare l\'header X-Powered-By.' },
      ],
    },
    notified: true,
  },
  {
    id: 'INC-0039',
    createdAt: '2026-12-10T10:00:48Z',
    snapshotId: 'S-111',
    host: '192.168.1.1',
    ports: [23],
    title: 'Telnet attivo sul gateway',
    severity: 'media',
    score: 55,
    status: 'risolto',
    niktoRun: false,
    nikto: [],
    cves: [],
    llm: {
      model: 'llama3.1:8b-instruct-q4_K_M',
      generatedAt: '2026-12-10T10:01:21Z',
      durationS: 28.4,
      riskDescription:
        'Il gateway espone Telnet sulla porta 23. Non sono state trovate CVE per la versione rilevata, ma Telnet trasmette credenziali in chiaro: chiunque sulla rete locale può intercettarle e ottenere il controllo del router.',
      mitigations: [
        { level: 'alta', title: 'Disattivare Telnet', text: 'Spegnere il servizio dal pannello del router e usare SSH per l\'amministrazione remota.' },
        { level: 'media', title: 'Cambiare la password di amministrazione', text: 'Se Telnet è stato usato, considerare la password compromessa e sostituirla.' },
      ],
    },
    notified: false,
  },
]

export const settings: Settings = {
  intervalMin: 30,
  targetSubnets: ['192.168.1.0/24'],
  notifyThreshold: 'alta',
  notifyChannel: 'email',
  notifyTarget: 'admin@rete.locale',
  ollamaModel: 'llama3.1:8b-instruct-q4_K_M',
  retentionDays: 90,
}

export const engineStatus: EngineStatus[] = [
  { container: 'scanner-nmap', status: 'in attesa', detail: 'Prossima scansione 15:00' },
  { container: 'scanner-nikto', status: 'in attesa', detail: 'Avviato solo su variazioni web' },
  { container: 'backend', status: 'attivo', detail: 'API e parsing XML' },
  { container: 'ollama', status: 'attivo', detail: 'llama3.1:8b caricato' },
  { container: 'database', status: 'attivo', detail: `${SNAPSHOT_COUNT} snapshot · conservazione 90 gg` },
]
