import type { HostScan, Port, ScanProfile, Snapshot } from './types'

// Fuso orario fisso: server e browser producono la stessa stringa (niente hydration mismatch).
const dateTime = new Intl.DateTimeFormat('it-IT', { timeZone: 'Europe/Rome', day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })
const time = new Intl.DateTimeFormat('it-IT', { timeZone: 'Europe/Rome', hour: '2-digit', minute: '2-digit' })

export const formatDateTime = (iso: string) => dateTime.format(new Date(iso)).replace(',', '')
export const formatTime = (iso: string) => time.format(new Date(iso))

/** Latenza misurata da Nmap: sulle reti locali spesso sotto il millisecondo. */
export const formatLatency = (ms: number | null | undefined) => (ms == null ? '—' : ms < 1 ? '<1 ms' : `${Math.round(ms)} ms`)

/** Durata leggibile: 45 → "45 s", 125 → "2 min 05 s". */
export function formatDuration(seconds: number): string {
  const total = Math.max(0, Math.round(seconds))
  return total < 60 ? `${total} s` : `${Math.floor(total / 60)} min ${String(total % 60).padStart(2, '0')} s`
}

/** Dimensione di un file: 5230000000 → "5,2 GB". */
export function formatBytes(bytes: number): string {
  const [value, unit] = bytes >= 1e9 ? [bytes / 1e9, 'GB'] : [bytes / 1e6, 'MB']
  return `${value.toLocaleString('it-IT', { maximumFractionDigits: unit === 'GB' ? 1 : 0 })} ${unit}`
}

export const PROFILE_LABEL: Record<ScanProfile, string> = {
  rapida: 'Rapida (-F)',
  servizi: 'Rilevamento servizi (-sV)',
  completa: 'Tutte le porte (-p-)',
}

export const PROFILE_FLAGS: Record<ScanProfile, string> = {
  rapida: '-F',
  servizi: '-sV',
  completa: '-sV -p-',
}

const pad = (value: string, size: number) => value.padEnd(size, ' ')

export const portVersion = (port: Port) => [port.product, port.version].filter(Boolean).join(' ')

/** Ricostruisce l'output testuale di Nmap per un host (vista "Output grezzo"). */
/** "192.168.1.6 · nome", o solo l'IP se il nome non è noto. */
export function hostLabel(ip: string, hostname?: string | null): string {
  return hostname ? `${ip} · ${hostname}` : ip
}

export function nmapOutput(snapshot: Snapshot, scan: HostScan, hostname?: string): string {
  const header = `Starting Nmap 7.95 ( https://nmap.org ) at ${formatDateTime(snapshot.takenAt)}
Nmap scan report for ${hostname ? `${hostname} (${scan.ip})` : scan.ip}`
  if (scan.status === 'offline') {
    return `${header}
Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn

Nmap done: 1 IP address (0 hosts up) scanned in ${snapshot.durationS.toFixed(2)} seconds`
  }
  const rows = scan.ports.map((port) => `${pad(`${port.port}/${port.protocol}`, 10)}${pad(port.state, 9)}${pad(port.service, 14)}${portVersion(port)}`)
  return `${header}
Host is up (${((scan.latencyMs ?? 0) / 1000).toFixed(5)}s latency).

PORT      STATE    SERVICE       VERSION
${rows.join('\n')}

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in ${snapshot.durationS.toFixed(2)} seconds`
}
