'use server'

// Server Action dimostrative. Quando il backend Python sarà pronto, queste funzioni
// inoltreranno la richiesta alle sue API (ad esempio POST /scans e PUT /settings).
// Una Server Action si può invocare con una POST diretta: ognuna verifica da sé la sessione.

import { getSettings, getSnapshots } from '@/lib/api'
import { getSession } from '@/lib/auth'
import { hosts } from '@/lib/mock-data'
import { SEVERITY_ORDER } from '@/lib/severity'
import type { ScanProfile, Settings, Snapshot } from '@/lib/types'

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/
const CIDR = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}\/(3[0-2]|[12]?\d)$/

const ipToInt = (ip: string) => ip.split('.').reduce((acc, octet) => (acc << 8) + Number(octet), 0) >>> 0

function inSubnet(ip: string, cidr: string): boolean {
  const [base, bits] = cidr.split('/')
  const mask = Number(bits) === 0 ? 0 : (~0 << (32 - Number(bits))) >>> 0
  return (ipToInt(ip) & mask) === (ipToInt(base) & mask)
}

export type ScanResult = { ok: true; snapshot: Snapshot } | { ok: false; error: string }

/** Scansione manuale (EI "avvio scansione manuale"): accetta solo bersagli nelle sottoreti autorizzate (RNF-5). */
export async function runManualScan(rawTarget: string, profile: ScanProfile): Promise<ScanResult> {
  await getSession()
  const target = rawTarget.trim()
  if (!target) return { ok: false, error: 'Inserisci un indirizzo IP o un hostname.' }

  const known = hosts.find((host) => host.ip === target || host.hostname === target)
  const ip = known?.ip ?? target
  if (!IPV4.test(ip)) return { ok: false, error: `"${target}" non è un indirizzo IPv4 né un host conosciuto.` }

  const settings = await getSettings()
  if (!settings.targetSubnets.some((cidr) => inSubnet(ip, cidr))) {
    return { ok: false, error: `${ip} è fuori dalle sottoreti autorizzate (${settings.targetSubnets.join(', ')}).` }
  }

  // Simula la durata di una scansione Nmap.
  await new Promise((resolve) => setTimeout(resolve, 1200))

  const [latest] = await getSnapshots()
  const previous = latest.hosts.find((host) => host.ip === ip)
  const scan = previous
    ? { ...previous, ports: profile === 'rapida' ? previous.ports.filter((port) => port.port < 10000) : previous.ports }
    : { ip, status: 'offline' as const, latencyMs: null, ports: [] }

  return {
    ok: true,
    snapshot: {
      id: `M-${Date.now().toString(36).toUpperCase()}`,
      takenAt: new Date().toISOString(),
      kind: 'manuale',
      profile,
      target: ip,
      durationS: profile === 'completa' ? 96.4 : profile === 'servizi' ? 8.7 : 2.4,
      hosts: [scan],
    },
  }
}

export type SaveResult = { ok: true; settings: Settings } | { ok: false; errors: Partial<Record<keyof Settings, string>> }

/** Salvataggio delle impostazioni con validazione lato server. */
export async function saveSettings(input: Settings): Promise<SaveResult> {
  await getSession()
  const errors: Partial<Record<keyof Settings, string>> = {}
  if (!Number.isInteger(input.intervalMin) || input.intervalMin < 5 || input.intervalMin > 1440) errors.intervalMin = 'Intervallo tra 5 e 1440 minuti.'
  if (input.targetSubnets.length === 0) errors.targetSubnets = 'Indica almeno una sottorete.'
  else if (input.targetSubnets.some((cidr) => !CIDR.test(cidr))) errors.targetSubnets = 'Usa la notazione CIDR, ad es. 192.168.1.0/24.'
  if (!SEVERITY_ORDER.includes(input.notifyThreshold)) errors.notifyThreshold = 'Soglia non valida.'
  if (!input.notifyTarget.trim()) errors.notifyTarget = 'Indica il destinatario delle notifiche.'
  if (!input.ollamaModel.trim()) errors.ollamaModel = 'Indica il modello Ollama.'
  if (!Number.isInteger(input.retentionDays) || input.retentionDays < 1 || input.retentionDays > 90) errors.retentionDays = 'Massimo 90 giorni (GDPR).'

  if (Object.keys(errors).length) return { ok: false, errors }
  // TODO: inviare al backend (PUT /settings). Per ora le impostazioni non vengono salvate davvero.
  return { ok: true, settings: input }
}
