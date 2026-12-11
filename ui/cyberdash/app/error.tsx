'use client'

// Errore durante il caricamento dei dati, di solito perché il backend è spento o non raggiungibile.
// In produzione Next.js non inoltra al browser il messaggio originale: il dettaglio è nei log del server.

import { useEffect } from 'react'
import { Icon } from '@/components/icon'

export default function ErrorPage({ error, retry }: { error: unknown; retry: () => void }) {
  useEffect(() => {
    console.error(error)
  }, [error])

  return (
    <main className="login-shell">
      <div className="login-card">
        <div className="brand"><span className="brand-mark"><Icon name="radar" size={19} /></span><span>CyberDash</span></div>
        <p className="eyebrow">Errore</p>
        <h1>Dati non disponibili</h1>
        <p>Il backend non risponde o ha restituito un errore. Controlla che il container sia avviato (docker compose ps) e riprova.</p>
        <button className="run-button" type="button" onClick={() => retry()}>Riprova</button>
      </div>
    </main>
  )
}
