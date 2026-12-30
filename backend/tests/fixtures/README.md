# Fixture dei test

Sono output **reali** di `scanner-nmap` (Nmap 7.95) e `scanner-nikto` (Nikto 2.1.6), registrati l'11/12/2026
su una rete Docker isolata con due container `nginx:1.27-alpine`. Sono stati scansionati solo i due IP del laboratorio.

| File | Situazione |
|---|---|
| `nmap-baseline.xml` | `172.30.99.10` e `172.30.99.11` accesi, nginx sulla porta 80 |
| `nmap-changed.xml` | `.10` apre anche la porta 8080; `.11` è spento (e quindi **assente** dall'XML) |
| `nmap-unchanged.xml` | stessa situazione di `nmap-changed.xml`, scansione successiva |
| `nikto-8080.xml` | Nikto sulla nuova porta 8080, con `-nossl` (4 rilievi) |
| `nikto-8080-ssl-bug.xml` | stessa scansione **senza** `-nossl`: Nikto tratta la porta come HTTPS, aggiunge un falso positivo TLS e un `<item>` con i segnaposto del template (`#ID#`) |
| `nvd-sample.json` | 7 record **reali** dei feed NVD JSON 2.0 (annata 2021 e `modified` dell'11/12/2026), con le sole descrizioni in inglese: nginx (CVE-2021-23017, CVE-2021-3618, quest'ultima anche per vsftpd), Apache 2.4.49 (CVE-2021-41773), OpenSSH 8.2–8.5 (CVE-2021-28041), una configurazione AND applicazione + Windows (CVE-2017-8540), una CVE solo firmware (CVE-2021-3014) e una ritirata (CVE-2016-20037) |
| `debian-sample.json` | Estratto **reale** del Debian Security Tracker (30/12/2026): 6 CVE di `openssh` (minori, corrette, senza importanza, aperte) e una di `nginx`, che l'import deve ignorare |

## Come rigenerarle
```bash
docker build -t cyberdash-lab-nmap scanner-nmap
docker build -t cyberdash-lab-nikto scanner-nikto
docker network create --subnet 172.30.99.0/24 cd-lab
docker run -d --name cd-lab-web1 --network cd-lab --ip 172.30.99.10 nginx:1.27-alpine
docker run -d --name cd-lab-web2 --network cd-lab --ip 172.30.99.11 nginx:1.27-alpine
mkdir -p out && chmod 777 out
docker run --rm --network cd-lab -v "$PWD/out":/out cyberdash-lab-nmap -sV -oX /out/nmap-baseline.xml 172.30.99.10 172.30.99.11

# Variazione: web1 ascolta anche su 8080, web2 viene spento
printf 'server { listen 80; location / { return 200; } }\nserver { listen 8080; location / { return 200; } }\n' > nginx-8080.conf
docker rm -f cd-lab-web1
docker run -d --name cd-lab-web1 --network cd-lab --ip 172.30.99.10 -v "$PWD/nginx-8080.conf":/etc/nginx/conf.d/default.conf:ro nginx:1.27-alpine
docker stop cd-lab-web2
docker run --rm --network cd-lab -v "$PWD/out":/out cyberdash-lab-nmap -sV -oX /out/nmap-changed.xml 172.30.99.10 172.30.99.11
docker run --rm --network cd-lab -v "$PWD/out":/out cyberdash-lab-nikto -h 172.30.99.10 -p 8080 -nossl -Format xml -output /out/nikto-8080.xml

# Pulizia
docker rm -f cd-lab-web1 cd-lab-web2 && docker network rm cd-lab
```

### Feed NVD
`nvd-sample.json` è stato estratto da `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2021.json.gz`
e `nvdcve-2.0-modified.json.gz` tenendo l'intestazione del feed e i record elencati sopra.
