import type { HostDiff, HostScan, Port, Snapshot, SnapshotDiff } from './types'

const portKey = (port: Port) => `${port.port}/${port.protocol}`

function serviceChanged(before: Port, after: Port): boolean {
  return before.service !== after.service || before.product !== after.product || before.version !== after.version || before.state !== after.state
}

/** Confronto tra due scansioni dello stesso host. */
export function diffHost(prev: HostScan | undefined, curr: HostScan | undefined): HostDiff | null {
  const ip = curr?.ip ?? prev?.ip
  if (!ip) return null

  const before = new Map((prev?.ports ?? []).map((port) => [portKey(port), port]))
  const after = new Map((curr?.ports ?? []).map((port) => [portKey(port), port]))

  const added: Port[] = []
  const changed: HostDiff['changed'] = []
  for (const [key, port] of after) {
    const old = before.get(key)
    if (!old) added.push(port)
    else if (serviceChanged(old, port)) changed.push({ before: old, after: port })
  }
  const removed = [...before].filter(([key]) => !after.has(key)).map(([, port]) => port)

  const statusChange = prev && curr && prev.status !== curr.status ? { before: prev.status, after: curr.status } : undefined

  if (!added.length && !removed.length && !changed.length && !statusChange) return null
  return { ip, added, removed, changed, statusChange }
}

/**
 * Confronto differenziale tra snapshot (RS-1.2).
 * Restituisce solo gli host che presentano variazioni.
 */
export function diffSnapshots(prev: Snapshot | null, curr: Snapshot): SnapshotDiff {
  // Il primo snapshot è la baseline: non c'è nulla con cui confrontarlo.
  if (!prev) return { fromId: null, toId: curr.id, hosts: [], hasChanges: false }

  const prevHosts = new Map(prev.hosts.map((host) => [host.ip, host]))
  const currHosts = new Map(curr.hosts.map((host) => [host.ip, host]))
  const ips = new Set([...prevHosts.keys(), ...currHosts.keys()])

  const hosts: HostDiff[] = []
  for (const ip of ips) {
    // Uno snapshot manuale copre solo alcuni host: confrontiamo solo quelli presenti in entrambi.
    if ((!prevHosts.has(ip) || !currHosts.has(ip)) && (prev.kind === 'manuale' || curr.kind === 'manuale')) continue
    const result = diffHost(prevHosts.get(ip), currHosts.get(ip))
    if (result) hosts.push(result)
  }

  return { fromId: prev.id, toId: curr.id, hosts, hasChanges: hosts.length > 0 }
}

export function countChanges(diff: SnapshotDiff): number {
  return diff.hosts.reduce((sum, host) => sum + host.added.length + host.removed.length + host.changed.length + (host.statusChange ? 1 : 0), 0)
}
