import type { HostDiff, HostScan, Port, SnapshotDiff } from './types'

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

export function countChanges(diff: SnapshotDiff): number {
  return diff.hosts.reduce((sum, host) => sum + host.added.length + host.removed.length + host.changed.length + (host.statusChange ? 1 : 0), 0)
}
