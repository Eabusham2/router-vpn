FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS go-base
ENV GOTOOLCHAIN=local GOMAXPROCS=4
RUN apk add --no-cache python3 patch
WORKDIR /src

FROM go-base AS caddy-build
ARG TARGETARCH
COPY server/naive/caddy ./server/naive/caddy
COPY deploy/build-naive-caddy.py ./deploy/build-naive-caddy.py
RUN python3 deploy/build-naive-caddy.py --target linux/$TARGETARCH --output /out/caddy --work /build/naive

FROM go-base AS enrollment-build
ARG TARGETARCH
COPY go.mod ./
COPY cmd/enrollment-supervisor ./cmd/enrollment-supervisor
COPY internal/enrollment ./internal/enrollment
RUN CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -p 4 -trimpath -ldflags='-s -w' -o /out/router-vpn-enrollment-supervisor ./cmd/enrollment-supervisor

FROM alpine:3.24.3@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a

USER root
ENV XDG_DATA_HOME=/data XDG_CONFIG_HOME=/config
RUN apk add --no-cache ca-certificates
COPY --from=enrollment-build /out/router-vpn-enrollment-supervisor /usr/local/bin/router-vpn-enrollment-supervisor
COPY --from=caddy-build /out/caddy /usr/bin/caddy
COPY --from=caddy-build /out/caddy.build.json /usr/local/share/router-vpn/naive-build.json
COPY --from=caddy-build /out/caddy-licenses /usr/local/share/licenses/naive
COPY --chmod=0755 server/naive/entrypoint.sh /usr/local/bin/router-vpn-naive
RUN mkdir -p /srv /data /config \
 && printf '%s\n' '<!doctype html><html><head><title>Welcome</title></head><body><h1>Welcome</h1><p>This site is online.</p></body></html>' >/srv/index.html \
 && test -x /usr/bin/caddy \
 && /usr/bin/caddy list-modules | grep -q 'forward_proxy'

ENTRYPOINT ["/usr/local/bin/router-vpn-naive"]
