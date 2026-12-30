'use client'

import { useActionState, useState } from 'react'
import { resetSystem } from '@/app/actions'
import { Icon } from './icon'

/** Ripristino di CyberDash: cancella tutto e riporta alla configurazione iniziale. Solo per l'amministratore, con la sua password. */
export function ResetForm({ username }: { username: string }) {
  const [state, action, pending] = useActionState(resetSystem, undefined)
  const [open, setOpen] = useState(false)

  return (
    <form action={action} className="panel" style={{ marginTop: 18 }}>
      <div className="panel-head"><div><p className="eyebrow">Zona pericolosa</p><h2>Ripristina CyberDash</h2></div></div>
      <div className="panel-body form-grid">
        <div className="field">
          <small>
            Cancella utenti, impostazioni, inventario, storico delle scansioni e incident, e blocca le scansioni in corso.
            Restano il database CVE e i modelli di Ollama. L&apos;operazione non si può annullare.
          </small>
        </div>
        {open && (
          <label className="field">
            <span>Password di {username}</span>
            {/* new-password: il browser non deve compilarla da solo, va scritta a mano */}
            <input type="password" name="password" autoComplete="new-password" maxLength={256} autoFocus required />
          </label>
        )}
        <div className="form-actions" style={{ marginTop: 0 }}>
          {open && state && <span className="command-hint error" role="alert" style={{ margin: 0 }}>{state.error}</span>}
          {open ? (
            <>
              <button key="cancel" type="button" className="compare-button" onClick={() => setOpen(false)} disabled={pending}>Annulla</button>
              <button key="confirm" type="submit" className="run-button danger" disabled={pending}>
                {pending ? <span className="spinner" /> : <Icon name="trash" size={16} />} Cancella tutto
              </button>
            </>
          ) : (
            <button key="open" type="button" className="compare-button danger" onClick={() => setOpen(true)}>
              <Icon name="trash" size={16} /> Ripristina…
            </button>
          )}
        </div>
      </div>
    </form>
  )
}
