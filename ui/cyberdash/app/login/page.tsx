// RS-3.1: accesso con credenziali prima di vedere i dati o modificare le soglie.

import { redirect } from 'next/navigation'
import { Suspense } from 'react'
import { isSetupRequired } from '@/lib/setup'
import { LoginForm } from './login-form'

/** Installazione nuova, senza utenti: si passa alla creazione dell'amministratore. */
async function SetupRedirect() {
  if (await isSetupRequired()) redirect('/setup')
  return null
}

export default function LoginPage() {
  return (
    <main className="login-shell">
      <Suspense fallback={null}>
        <SetupRedirect />
      </Suspense>
      <LoginForm />
    </main>
  )
}
