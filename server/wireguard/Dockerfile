FROM golang:1.26.3-bookworm AS go-build
# Latest upstream stable tag 0.0.20250522, authenticated by the Go checksum log.
ARG WIREGUARD_GO_COMMIT=f333402bd9cbe0f3eeb02507bd14e23d7d639280
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN set -eux; \
    module=golang.zx2c4.com/wireguard; \
    go mod download -json "$module@$WIREGUARD_GO_COMMIT" > /tmp/wireguard-module.json; \
    grep -F '"Sum": "h1:whnFRlWMcXI9d+ZbWg+4sHnLp52d5yiIPUxMBSt4X9A="' /tmp/wireguard-module.json; \
    wireguard_source=$(go list -m -f '{{.Dir}}' "$module@$WIREGUARD_GO_COMMIT"); \
    mkdir -p /out; \
    cd "$wireguard_source"; \
    go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -o /out/wireguard-go .; \
    go mod verify

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends bash iproute2 iptables nftables wireguard-tools ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=go-build /out/wireguard-go /usr/local/bin/wireguard-go
COPY server/wireguard/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh \
 && /bin/bash -n /entrypoint.sh \
 && command -v wireguard-go >/dev/null \
 && command -v iptables-legacy >/dev/null \
 && command -v ip6tables-legacy >/dev/null
ENTRYPOINT ["/entrypoint.sh"]
