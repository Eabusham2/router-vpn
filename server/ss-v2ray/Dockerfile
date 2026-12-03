FROM golang:1.26.3-alpine AS enrollment-build
WORKDIR /src
COPY go.mod ./
COPY cmd/enrollment-supervisor ./cmd/enrollment-supervisor
COPY internal/enrollment ./internal/enrollment
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/router-vpn-enrollment-supervisor ./cmd/enrollment-supervisor

FROM golang:1.23.12-alpine AS plugin
ARG V2RAY_PLUGIN_COMMIT=e9af1cdd2549d528deb20a4ab8d61c5fbe51f306
RUN apk add --no-cache ca-certificates curl tar
RUN mkdir -p /src/v2ray-plugin /out \
 && curl -fL --retry 5 --retry-delay 2 \
      "https://github.com/shadowsocks/v2ray-plugin/archive/${V2RAY_PLUGIN_COMMIT}.tar.gz" \
      -o /tmp/v2ray-plugin.tar.gz \
 && tar -xzf /tmp/v2ray-plugin.tar.gz -C /src/v2ray-plugin --strip-components=1 \
 && rm -f /tmp/v2ray-plugin.tar.gz \
 && cd /src/v2ray-plugin \
 && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/v2ray-plugin .

FROM ghcr.io/shadowsocks/ssserver-rust:v1.24.0
COPY --from=enrollment-build /out/router-vpn-enrollment-supervisor /usr/local/bin/router-vpn-enrollment-supervisor
COPY --from=plugin /out/v2ray-plugin /usr/bin/v2ray-plugin
COPY server/ss-v2ray/entrypoint.sh /usr/bin/router-vpn-ss-v2ray
RUN chmod +x /usr/bin/router-vpn-ss-v2ray /usr/bin/v2ray-plugin
ENTRYPOINT ["/usr/bin/router-vpn-ss-v2ray"]
