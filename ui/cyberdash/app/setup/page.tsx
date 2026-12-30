// Primo avvio: creazione dell'amministratore dal browser, senza passare dal file .env.

import { redirect } from 'next/navigation'
import { Suspense } from 'react'
import { isSetupRequired } from '@/lib/setup'
import { SetupForm } from './setup-form'

async function SetupGate() {
  if (!(await isSetupRequired())) redirect('/login')
  return <SetupForm />
}

export default function SetupPage() {
  return (
    <main className="login-shell">
      <Suspense fallback={null}>
        <SetupGate />
      </Suspense>
    </main>
  )
}
