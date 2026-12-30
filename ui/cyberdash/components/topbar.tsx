'use client'

import Link from 'next/link'
import { usePathname } from 'next/navigation'
import { useState } from 'react'
import { Brand } from './brand'
import { Icon } from './icon'
import { SeverityPill } from './ui'
import { formatTime, hostLabel } from '@/lib/format'
import type { EngineStatus, Incident } from '@/lib/types'
import { logout } from '@/app/login/actions'

const NAV = [
  { href: '/', label: 'Panoramica', icon: 'grid' },
  { href: '/scansioni', label: 'Scansioni', icon: 'radar' },
  { href: '/incident', label: 'Incident', icon: 'alert' },
  { href: '/storico', label: 'Storico', icon: 'history' },
  { href: '/chiedi', label: 'Chiedi al modello', icon: 'sparkle' },
  { href: '/impostazioni', label: 'Impostazioni', icon: 'settings' },
]

type Menu = 'engine' | 'bell' | 'user' | null

/** Iniziali per l'avatar: "mario.rossi" → "MR", "admin" → "AD". */
function initials(username: string): string {
  const parts = username.split(/[\s._-]+/).filter(Boolean)
  const letters = parts.length > 1 ? parts[0][0] + parts[1][0] : username.slice(0, 2)
  return letters.toUpperCase()
}

export function Topbar({ engine, alerts, openIncidents, username }: { engine: EngineStatus[]; alerts: Incident[]; openIncidents: number; username: string }) {
  const pathname = usePathname()
  const [menu, setMenu] = useState<Menu>(null)
  const toggle = (value: Menu) => setMenu((current) => (current === value ? null : value))
  const has = (status: EngineStatus['status']) => engine.some((item) => item.status === status)
  const problem = has('arrestato') ? '#ee8989' : has('da configurare') ? '#e0b76e' : null

  return (
    <header className="topbar">
      <Link href="/" className="brand"><Brand /></Link>

      <nav className="nav-tabs" aria-label="Sezioni">
        {NAV.map((item) => {
          const active = item.href === '/' ? pathname === '/' : pathname.startsWith(item.href)
          return (
            <Link key={item.href} href={item.href} className={active ? 'active' : ''} aria-current={active ? 'page' : undefined}>
              <Icon name={item.icon} size={15} /><span className="label">{item.label}</span>
              {item.href === '/incident' && openIncidents > 0 && <span className="nav-count">{openIncidents}</span>}
            </Link>
          )
        })}
      </nav>

      {menu && <div style={{ position: 'fixed', inset: 0, zIndex: 25 }} onClick={() => setMenu(null)} aria-hidden="true" />}

      <div className="top-actions">
        <div className="popover">
          <button className="connection" onClick={() => toggle('engine')} aria-expanded={menu === 'engine'}>
            <i style={problem ? { background: problem, boxShadow: 'none' } : undefined} /> Motore locale
          </button>
          {menu === 'engine' && (
            <div className="popover-panel">
              <p className="eyebrow">Container Docker</p>
              {engine.map((item) => (
                <div className="popover-row" key={item.container}>
                  <span className={`status-dot ${item.status === 'attivo' ? '' : item.status === 'arrestato' ? 'offline' : 'warning'}`} />
                  <span><strong>{item.container}</strong><br /><small>{item.detail}</small></span>
                  <small>{item.status}</small>
                </div>
              ))}
              <p className="panel-note" style={{ padding: '0 8px 4px', margin: '8px 0 0' }}>Tutto viene eseguito in locale: nessun dato lascia la rete.</p>
            </div>
          )}
        </div>

        <div className="popover">
          <button className="icon-button" onClick={() => toggle('bell')} aria-label={`Notifiche: ${alerts.length}`} aria-expanded={menu === 'bell'}>
            <Icon name="bell" />
            {alerts.length > 0 && <span className="badge-count">{alerts.length}</span>}
          </button>
          {menu === 'bell' && (
            <div className="popover-panel">
              <p className="eyebrow">Sopra la soglia di notifica</p>
              {alerts.length === 0 && <p className="popover-empty">Nessun incident da gestire.</p>}
              {alerts.map((incident) => (
                <Link className="popover-row" key={incident.id} href={`/incident?id=${incident.id}`} onClick={() => setMenu(null)}>
                  <span className={`status-dot ${incident.severity}`} />
                  <span><strong>{hostLabel(incident.host, incident.hostname)}</strong><br /><small>{incident.title}</small></span>
                  <span style={{ textAlign: 'right' }}><SeverityPill level={incident.severity} /><br /><small>{formatTime(incident.createdAt)}</small></span>
                </Link>
              ))}
            </div>
          )}
        </div>

        <Link className="icon-button" href="/impostazioni" aria-label="Impostazioni"><Icon name="settings" /></Link>

        <div className="popover">
          <button className="avatar" onClick={() => toggle('user')} aria-label={`Account di ${username}`} aria-expanded={menu === 'user'}>{initials(username)}</button>
          {menu === 'user' && (
            <div className="popover-panel" style={{ width: 220 }}>
              <p className="eyebrow">Amministratore di rete</p>
              <p className="popover-row" style={{ gridTemplateColumns: '1fr', margin: 0 }}><strong>{username}</strong></p>
              <form action={logout}>
                <button className="popover-row" type="submit" style={{ gridTemplateColumns: '16px 1fr', cursor: 'pointer' }}>
                  <Icon name="logout" size={15} /><span>Esci</span>
                </button>
              </form>
            </div>
          )}
        </div>
      </div>
    </header>
  )
}
