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
