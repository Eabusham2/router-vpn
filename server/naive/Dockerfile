FROM golang:1.26.3-alpine AS enrollment-build
WORKDIR /src
COPY go.mod ./
COPY cmd/enrollment-supervisor ./cmd/enrollment-supervisor
COPY internal/enrollment ./internal/enrollment
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/router-vpn-enrollment-supervisor ./cmd/enrollment-supervisor

FROM pocat/naiveproxy:v2.11.7-uot@sha256:4242f8b4f45c7dcc78b338eb78b5f8ce5366783da61385eccebd04664a16d9be

USER root
ENV XDG_DATA_HOME=/data XDG_CONFIG_HOME=/config
COPY --from=enrollment-build /out/router-vpn-enrollment-supervisor /usr/local/bin/router-vpn-enrollment-supervisor
COPY --chmod=0755 server/naive/entrypoint.sh /usr/local/bin/router-vpn-naive
RUN mkdir -p /srv \
 && printf '%s\n' '<!doctype html><html><head><title>Welcome</title></head><body><h1>Welcome</h1><p>This site is online.</p></body></html>' >/srv/index.html \
 && test -x /usr/bin/caddy \
 && /usr/bin/caddy list-modules | grep -q 'forward_proxy'

ENTRYPOINT ["/usr/local/bin/router-vpn-naive"]
