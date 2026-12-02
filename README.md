# Test scanner Nmap + Nikto

Verifica che i container degli scanner generino i file XML su un bersaglio di laboratorio (nginx).

> Usare solo su bersagli propri o autorizzati.

## Requisiti
- Docker con il plugin Compose (`docker compose version` deve rispondere)
- Il repo aggiornato (`git pull`) sul branch `dev`

## 1. Avvia il bersaglio
```bash
docker compose up -d lab-nginx
docker compose ps        # lab-nginx deve risultare "Up"
```

## 2. Prepara le cartelle di output
```bash
mkdir -p data/scans/incoming data/scans/nikto
```

## 3. Scansione Nmap
```bash
docker compose run --rm scanner-nmap -sV -oX /data/scans/incoming/test.xml lab-nginx
```
Devi vedere a schermo `80/tcp open http nginx 1.27.x`.

## 4. Scansione Nikto
```bash
docker compose run --rm scanner-nikto -h lab-nginx -p 80 -Format xml -output /data/scans/nikto/test.xml
```
Dura qualche secondo (o pochi minuti). A schermo vedi i problemi trovati (intestazioni di sicurezza mancanti, ecc.).

## 5. Controlla i file generati
```bash
ls data/scans/incoming data/scans/nikto
head -30 data/scans/incoming/test.xml     # cerca <port portid="80"> e <service ... product="nginx">
head -30 data/scans/nikto/test.xml        # cerca <niktoscan> e i vari <item>
```
Gli XML non vengono committati (sono nel `.gitignore`).

## 6. Pulizia
```bash
docker compose down
```

## Problemi comuni
| Sintomo | Causa / soluzione |
|---|---|
| Modifico un Dockerfile ma non cambia nulla | Serve ricostruire: `docker compose build scanner-nmap` (o `scanner-nikto`) |
| `Permission denied` o file di proprietà root in `data/` (Linux) | `sudo chown -R $USER data` |
| Nmap non trova l'host | Controlla che `lab-nginx` sia `Up` con `docker compose ps` |
| Nikto: `ERROR: reading DTD` | Immagine vecchia: ricostruisci con `docker compose build scanner-nikto` |
| Avviso `buildx plugin not found` | Solo un avviso, si può ignorare |