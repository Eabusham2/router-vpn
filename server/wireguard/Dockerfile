FROM golang:1.26.3-bookworm AS go-build
# Latest upstream stable tag 0.0.20250522, authenticated by the Go checksum log.
ARG WIREGUARD_GO_COMMIT=f333402bd9cbe0f3eeb02507bd14e23d7d639280
ARG ROUTER_GSO_PATCH_SHA256=80c48b86a022ec7e08ffc2a01d5ef6a1c8676bfe43a274dc2c1720bbc7dcee4a
COPY server/wireguard/gso-scatter-gather.patch /opt/routervpn-build/gso-scatter-gather.patch
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN set -eux; \
    printf '%s  %s\n' "$ROUTER_GSO_PATCH_SHA256" /opt/routervpn-build/gso-scatter-gather.patch | sha256sum -c -; \
    module=golang.zx2c4.com/wireguard; \
    go mod download -json "$module@$WIREGUARD_GO_COMMIT" > /tmp/wireguard-module.json; \
    grep -F '"Sum": "h1:whnFRlWMcXI9d+ZbWg+4sHnLp52d5yiIPUxMBSt4X9A="' /tmp/wireguard-module.json; \
    wireguard_source=$(go list -m -f '{{.Dir}}' "$module@$WIREGUARD_GO_COMMIT"); \
    mkdir -p /out /src/wireguard; \
    cp -a "$wireguard_source/." /src/wireguard/; \
    chmod -R u+w /src/wireguard; \
    cd /src/wireguard; \
    printf '%s  %s\n' '83d33cf056d7e8335ccde37747994eba0a4d16ef02933f3f1f68378fb97fdc38' conn/bind_std.go 'cd22efe88640e08db42a5ff869736406ac925f53f2f809daf1a161cd2b1d39a4' conn/bind_std_test.go | sha256sum -c -; \
    git apply --check --whitespace=error-all /opt/routervpn-build/gso-scatter-gather.patch; \
    git apply --whitespace=error-all /opt/routervpn-build/gso-scatter-gather.patch; \
    printf '%s  %s\n' 'd196f05467244830e6dc685072604be1aba5864e8cdf9d614c160e7798cf58f6' conn/bind_std.go '23daec25dee527b0d5141619a70ead1a1f56a4b17dad9e5cd4f6ce3a8f67ae3c' conn/bind_std_test.go | sha256sum -c -; \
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
