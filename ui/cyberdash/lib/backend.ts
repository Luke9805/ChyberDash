import 'server-only'

// Chiamate dal server Next.js al backend FastAPI. Il backend non è esposto al browser:
// il token resta nel cookie httpOnly e viene inoltrato qui come "Authorization: Bearer".

const API_URL = (process.env.CYBERDASH_API_URL ?? 'http://127.0.0.1:18000').replace(/\/+$/, '')

export class BackendUnavailable extends Error {
  constructor(cause: unknown) {
    super(`Il backend non risponde (${API_URL}).`, { cause })
    this.name = 'BackendUnavailable'
  }
}

export async function backendFetch(path: string, { token, ...init }: RequestInit & { token?: string } = {}): Promise<Response> {
  const headers = new Headers(init.headers)
  if (token) headers.set('Authorization', `Bearer ${token}`)
  if (init.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
  try {
    return await fetch(`${API_URL}${path}`, { ...init, headers, cache: 'no-store' })
  } catch (error) {
    throw new BackendUnavailable(error)
  }
}

/** Il messaggio d'errore del backend ({"detail": "..."}), se è un testo. */
export async function errorDetail(response: Response, fallback: string): Promise<string> {
  try {
    const body = await response.json()
    if (typeof body?.detail === 'string') return body.detail
  } catch {
    // corpo vuoto o non JSON
  }
  return fallback
}
