FROM alpine:3.20
# jq: lettura dei job JSON scritti dal backend. perl-net-ssleay: senza, Nikto non può controllare i servizi HTTPS
RUN apk add --no-cache nikto jq perl-net-ssleay \
 && sed -i 's|^NIKTODTD=.*|NIKTODTD=/etc/nikto/docs/nikto.dtd|' /etc/nikto.conf
COPY scan-loop.sh /usr/local/bin/scan-loop.sh
RUN chmod 755 /usr/local/bin/scan-loop.sh
# Senza argomenti: esegue i job richiesti dal backend. Con argomenti: equivale a nikto.pl.
ENTRYPOINT ["/usr/local/bin/scan-loop.sh"]
