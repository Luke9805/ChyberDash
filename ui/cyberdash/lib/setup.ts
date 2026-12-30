import 'server-only'

// Configurazione iniziale: finché il backend non ha utenti, la dashboard propone /setup.

import { connection } from 'next/server'
import { BackendUnavailable, backendFetch } from './backend'

/** false anche se il backend non risponde: in quel caso è il login a mostrare l'errore. */
export async function isSetupRequired(): Promise<boolean> {
  await connection() // da chiedere a ogni richiesta, mai durante la build
  try {
    const response = await backendFetch('/auth/setup')
    return response.ok && ((await response.json()) as { required: boolean }).required
  } catch (error) {
    if (error instanceof BackendUnavailable) return false
    throw error
  }
}
