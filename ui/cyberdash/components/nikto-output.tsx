'use client'

import { useEffect, useRef, useState } from 'react'
import { getScanOutput } from '@/app/actions'
import { Icon } from './icon'

const POLL_MS = 2000

/** Output grezzo di Nikto mentre lavora. Chiuso all'inizio: si chiede al backend solo quando è aperto. */
export function NiktoOutput({ scanId }: { scanId: string }) {
  const [open, setOpen] = useState(false)
  const [text, setText] = useState<string | null>(null)
  const box = useRef<HTMLPreElement>(null)
  const follow = useRef(true) // resta sull'ultima riga, finché l'utente non torna indietro

  useEffect(() => {
    if (!open) return
    let cancelled = false
    let timer: number | undefined
    const tick = async () => {
      const latest = document.hidden ? null : await getScanOutput(scanId)
      if (cancelled) return
      if (latest !== null) setText(latest)
      timer = window.setTimeout(tick, POLL_MS)
    }
    tick()
    return () => {
      cancelled = true
      window.clearTimeout(timer)
    }
  }, [open, scanId])

  useEffect(() => {
    if (box.current && follow.current) box.current.scrollTop = box.current.scrollHeight
  }, [text])

  return (
    <div className="scan-output">
      <button type="button" className="terminal-toggle" onClick={() => setOpen((value) => !value)} aria-expanded={open}>
        <span><Icon name="terminal" size={15} /> Output grezzo di Nikto</span>
        <span>{open ? 'Nascondi' : 'Mostra'} <i className={open ? 'rotated' : ''}>⌄</i></span>
      </button>
      {open && (
        <pre
          className="terminal-output"
          ref={box}
          tabIndex={0}
          aria-label="Output grezzo di Nikto"
          onScroll={({ currentTarget: el }) => { follow.current = el.scrollHeight - el.scrollTop - el.clientHeight < 30 }}
        >
          {text || 'In attesa del primo output…'}
        </pre>
      )}
    </div>
  )
}
