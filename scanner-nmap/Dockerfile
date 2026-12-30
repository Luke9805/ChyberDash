FROM alpine:3.20
# jq: lettura della configurazione e dei job JSON scritti dal backend
# util-linux-misc: comando script, che dà a Nmap un terminale (senza, non scrive l'avanzamento)
RUN apk add --no-cache nmap nmap-scripts jq util-linux-misc
# Nome degli host che non sono nel DNS (mDNS)
COPY scripts/cyberdash-name.nse /usr/share/nmap/scripts/
COPY scan-loop.sh /usr/local/bin/scan-loop.sh
RUN chmod 755 /usr/local/bin/scan-loop.sh
# Senza argomenti: servizio periodico. Con argomenti: equivale al comando nmap.
ENTRYPOINT ["/usr/local/bin/scan-loop.sh"]
