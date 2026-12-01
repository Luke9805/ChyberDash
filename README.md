
passi fatti per ottenere la scansione in data/scans/incoming

```
docker build -t cyberdash-nmap ./scanner-nmap
docker network create cyberdash-net
docker run -d --name lab-nginx --network cyberdash-net nginx:1.27-alpine
docker run --rm --network cyberdash-net -v "$(pwd)/data:/data" \
  cyberdash-nmap -sV -oX /data/scans/incoming/test.xml lab-nginx
```
