FROM alpine:3.20

RUN apk add --no-cache tor netcat-openbsd && \
    addgroup -S toruser && adduser -S -G toruser toruser && \
    mkdir -p /var/lib/tor /etc/tor && \
    chown -R toruser:toruser /var/lib/tor /etc/tor

COPY torrc /etc/tor/torrc

USER toruser
EXPOSE 9050

ENTRYPOINT ["tor", "-f", "/etc/tor/torrc"]
