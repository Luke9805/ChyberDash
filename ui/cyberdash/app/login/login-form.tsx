'use client'

import { useSearchParams } from 'next/navigation'
import { Suspense, useActionState } from 'react'
import { Icon } from '@/components/icon'
import { login } from './actions'

/** Legge ?next= e ?scaduta= dall'indirizzo: sta in Suspense perché dipende dalla richiesta. */
function RequestFields({ showNotice }: { showNotice: boolean }) {
  const params = useSearchParams()
  return (
    <>
      <input type="hidden" name="next" value={params.get('next') ?? '/'} />
      {showNotice && params.has('scaduta') && <small className="command-hint" style={{ margin: 0 }}>Sessione scaduta: accedi di nuovo.</small>}
    </>
  )
}

export function LoginForm() {
  const [state, action, pending] = useActionState(login, undefined)

  return (
    <form className="login-card" action={action}>
      <div className="brand"><span className="brand-mark"><Icon name="radar" size={19} /></span><span>CyberDash</span></div>
      <p className="eyebrow">Area riservata</p>
      <h1>Accedi</h1>
      <p>Accesso riservato agli amministratori di rete.</p>
      <div className="form-grid">
        <label className="field">
          <span>Nome utente</span>
          <input name="username" defaultValue={state?.username} key={state?.username} autoComplete="username" autoFocus required />
        </label>
        <label className="field">
          <span>Password</span>
          <input name="password" type="password" autoComplete="current-password" required />
        </label>
        <Suspense fallback={null}>
          <RequestFields showNotice={!state?.error} />
        </Suspense>
        {state?.error && <small className="command-hint error" style={{ margin: 0 }} role="alert">{state.error}</small>}
        <button className="run-button" type="submit" disabled={pending}>
          {pending ? <span className="spinner" /> : <Icon name="lock" size={16} />} Accedi
        </button>
      </div>
      <p className="login-foot"><Icon name="shield" size={14} /> Le credenziali restano sul server locale.</p>
    </form>
  )
}
