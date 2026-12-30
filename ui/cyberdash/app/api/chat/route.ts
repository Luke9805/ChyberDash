// Chat con l'LLM locale. È un Route Handler e non una Server Action perché la risposta arriva in streaming:
// inoltra al browser gli eventi del backend (POST /chat), un oggetto JSON per riga.

import { BackendUnavailable, backendFetch, errorDetail } from '@/lib/backend'
import { getSessionToken } from '@/lib/session'

const problem = (status: number, detail: string) => Response.json({ detail }, { status })

export async function POST(request: Request): Promise<Response> {
  const token = await getSessionToken()
  if (!token) return problem(401, 'Sessione scaduta: accedi di nuovo.')
  // Con questo Content-Type un altro sito non può inviare la richiesta senza il permesso del browser (CORS).
  if (!request.headers.get('content-type')?.startsWith('application/json')) return problem(415, 'Formato non valido.')
  try {
    // signal: se il browser chiude la pagina o preme Ferma, anche il modello si ferma.
    const response = await backendFetch('/chat', { method: 'POST', body: await request.text(), token, signal: request.signal })
    if (response.status === 401) return problem(401, 'Sessione scaduta: accedi di nuovo.')
    if (!response.ok) return problem(response.status, await errorDetail(response, `Domanda non inviata (errore ${response.status}).`))
    // no-transform: senza compressione, che tratterrebbe le parole invece di mostrarle subito.
    return new Response(response.body, { headers: { 'Content-Type': 'application/x-ndjson', 'Cache-Control': 'no-store, no-transform' } })
  } catch (error) {
    if (error instanceof BackendUnavailable) return problem(503, 'Il backend non risponde: controlla che il container sia avviato.')
    throw error
  }
}
