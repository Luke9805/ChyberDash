import 'server-only'

// Verifica della sessione (RS-3.1). proxy.ts controlla solo che il cookie esista; la verifica
// vera la fa il backend su /auth/me. Va chiamata da ogni Server Component o Server Action che
// legge o modifica dati: React cache() evita di ripetere la chiamata nella stessa richiesta.

import { redirect } from 'next/navigation'
import { cache } from 'react'
import { backendFetch } from './backend'
import { getSessionToken } from './session'

export type CurrentUser = { username: string; isAdmin: boolean }
export type Session = { token: string; user: CurrentUser }

export const getSession = cache(async (): Promise<Session> => {
  const token = await getSessionToken()
  if (!token) redirect('/login')
  const response = await backendFetch('/auth/me', { token })
  // Token scaduto, alterato o revocato da un cambio password.
  if (response.status === 401) redirect('/login?scaduta=1')
  if (!response.ok) throw new Error(`Il backend ha risposto ${response.status} su /auth/me.`)
  return { token, user: (await response.json()) as CurrentUser }
})

export async function getCurrentUser(): Promise<CurrentUser> {
  return (await getSession()).user
}
