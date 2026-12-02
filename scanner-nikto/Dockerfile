FROM alpine:3.20
RUN apk add --no-cache nikto \
 && sed -i 's|^NIKTODTD=.*|NIKTODTD=/etc/nikto/docs/nikto.dtd|' /etc/nikto.conf
ENTRYPOINT ["nikto.pl"]