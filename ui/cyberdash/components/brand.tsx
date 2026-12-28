import Image from 'next/image'

/** Logo e nome dell'applicazione: header, login e pagina d'errore. Il file è anche l'icona della scheda. */
export function Brand() {
  // Il nome è scritto accanto, quindi per gli screen reader l'immagine è decorativa.
  return <><Image src="/logo.svg" alt="" width={36} height={36} unoptimized /><span>CyberDash</span></>
}
