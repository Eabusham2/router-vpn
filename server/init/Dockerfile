FROM golang:1.26.3-alpine AS binaries
RUN apk add --no-cache python3
WORKDIR /src
COPY . .
RUN python3 deploy/prepare-go-windows-sockets.py --output /opt/routervpn-go --receipt dist/GO-WINDOWS-SOCKETS.json
ENV GOROOT=/opt/routervpn-go GOTOOLCHAIN=local
ENV PATH="/opt/routervpn-go/bin:${PATH}"
RUN mkdir -p dist \
 && for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do \
      GOOS=${target%/*}; GOARCH=${target#*/}; ext=''; [ "$GOOS" = windows ] && ext='.exe'; \
      CGO_ENABLED=0 GOOS=$GOOS GOARCH=$GOARCH go build -trimpath -ldflags='-s -w' -o "dist/router-vpn-client-${GOOS}-${GOARCH}${ext}" ./cmd/client; \
      CGO_ENABLED=0 GOOS=$GOOS GOARCH=$GOARCH go build -trimpath -ldflags='-s -w' -o "dist/router-vpn-start-layer-relay-${GOOS}-${GOARCH}${ext}" ./cmd/start-layer-relay; \
      CGO_ENABLED=0 GOOS=$GOOS GOARCH=$GOARCH go build -trimpath -ldflags='-s -w' -o "dist/router-vpn-update-${GOOS}-${GOARCH}${ext}" ./cmd/app-update; \
    done \
 && for arch in amd64 arm64; do \
      CGO_ENABLED=0 GOOS=windows GOARCH=$arch go build -trimpath -ldflags='-s -w -H=windowsgui' -o "dist/RouterVPN-${arch}.exe" ./cmd/windows-app-launcher; \
      CGO_ENABLED=0 GOOS=windows GOARCH=$arch go build -trimpath -ldflags='-s -w -H=windowsgui' -o "dist/RouterVPNPortable-${arch}.exe" ./cmd/portable-bootstrap; \
      CGO_ENABLED=0 GOOS=windows GOARCH=$arch go build -trimpath -ldflags='-s -w -H=windowsgui' -o "dist/RouterVPNPortableCore-${arch}.exe" ./cmd/portable-launcher; \
      CGO_ENABLED=0 GOOS=windows GOARCH=$arch go build -trimpath -ldflags='-s -w -H=windowsgui' -o "dist/RouterVPNSetupRuntime-${arch}.exe" ./cmd/portable-runtime-setup; \
    done \
 && for target in linux/amd64 linux/arm64; do \
      GOOS=${target%/*}; GOARCH=${target#*/}; \
      CGO_ENABLED=0 GOOS=$GOOS GOARCH=$GOARCH go build -trimpath -ldflags='-s -w' -o "dist/router-vpn-agent-${GOOS}-${GOARCH}" ./cmd/router-agent; \
    done \
 && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/router-vpn-enrollment-supervisor ./cmd/enrollment-supervisor

# The HTTP/3 DNS helper has a separately pinned module/toolchain. This remains
# an image-build step in CI; the production host pulls the finished image.
FROM --platform=$BUILDPLATFORM golang:1.26.3-alpine AS dnsproxy
RUN apk add --no-cache git python3
WORKDIR /src
COPY . /src
RUN set -eu; for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do \
      system=${target%/*}; arch=${target#*/}; ext=''; [ "$system" != windows ] || ext='.exe'; \
      python3 /src/deploy/build-dnsproxy.py build "$target" "/dns-dist/router-vpn-dns-${system}-${arch}${ext}"; \
    done

# Runtime Go exists only for the bounded requested-package fallback. The normal
# path assembles from the exact-image prebuilt components above. Go is used only
# if a supported Windows/Portable component is unexpectedly absent. The
# native AppKit/GTK SDK environments are intentionally not installed here;
# macOS/Linux desktop fallback requires the exact-SHA native GitHub artifact.
FROM golang:1.26.3-bookworm AS go-toolchain
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 \
 && rm -rf /var/lib/apt/lists/*
COPY deploy/prepare-go-windows-sockets.py /tmp/routervpn/deploy/prepare-go-windows-sockets.py
RUN python3 /tmp/routervpn/deploy/prepare-go-windows-sockets.py --output /opt/routervpn-go

# The small AWG-only compatibility runtime is cross-built at image creation.
# The complete CGO/Rust/Cronet runtime below arrives from the same-source host
# producer; neither engine is compiled or started on the live home node.
FROM --platform=$BUILDPLATFORM golang:1.26.3-alpine AS amnezia
RUN apk add --no-cache git python3
WORKDIR /src
COPY . /src
RUN set -eu; for arch in amd64 arm64; do \
      python3 /src/deploy/build-amnezia-runtime.py "windows/$arch" "/amnezia/windows-$arch"; \
    done

# The full upstream server keeps every official feature tag; only verified
# owned QUIC/HY2 module copies receive the masking-aware batching correction.
FROM --platform=$BUILDPLATFORM golang:1.26.11-bookworm AS patched-singbox
ARG TARGETARCH
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git python3 \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY deploy/build-server-sing-box.py deploy/prepare-hysteria2-deadlines.py /src/deploy/
COPY mobile/hysteria2/quic_packet_transform.go.tmpl mobile/hysteria2/salamander_packet_transform.go.tmpl /src/mobile/hysteria2/
COPY server/sing-box/install-release.sh /src/server/sing-box/install-release.sh
RUN python3 /src/deploy/build-server-sing-box.py linux/${TARGETARCH} /patched

# Build from the verified upstream release; do not depend on a registry tag
# being published before this image in the same release matrix.
FROM --platform=$BUILDPLATFORM debian:bookworm-slim AS singbox
ARG TARGETARCH
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl gzip tar \
 && rm -rf /var/lib/apt/lists/*
COPY server/sing-box/install-release.sh /usr/local/bin/install-sing-box-release
RUN sh /usr/local/bin/install-sing-box-release "$TARGETARCH" /out
FROM --platform=$BUILDPLATFORM golang:1.26.3-alpine AS xray
RUN apk add --no-cache git python3
WORKDIR /src
COPY . /src
# Prepared at image build time in CI; the private server never recompiles these
# engines at startup or when serving a requested package.
RUN python3 /src/deploy/build-xray-runtime.py all /xray
# The server CLI is independent of the native client wrappers above.
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine AS xray-server
RUN apk add --no-cache git python3
WORKDIR /src
COPY . /src
ARG TARGETARCH
RUN python3 /src/deploy/build-xray-runtime.py linux/${TARGETARCH} /server-xray --server
FROM ghcr.io/rosenpass/rosenpass:sha-00569eb AS rosenpass

FROM debian:bookworm-slim
ARG TARGETARCH
RUN apt-get update \
 && apt-get install -y --no-install-recommends bash ca-certificates curl iproute2 iptables nftables openssl procps python3 qrencode wireguard-tools zip \
 && rm -rf /var/lib/apt/lists/*
COPY --from=go-toolchain /opt/routervpn-go /usr/local/go
ENV GOROOT=/usr/local/go GOTOOLCHAIN=local
ENV PATH="/usr/local/go/bin:${PATH}"
COPY --from=singbox /out/libcronet.so /usr/local/bin/
COPY --from=patched-singbox /patched/sing-box /usr/local/bin/
COPY --from=patched-singbox /patched/SING-BOX-RUNTIME.json /patched/BUILDINFO.txt /patched/SING-BOX-LICENSE /usr/local/share/routervpn/server-sing-box/
COPY --from=singbox /out/LICENSE /usr/local/share/licenses/sing-box/LICENSE
COPY --from=xray-server /server-xray/ /src/runtime/server-xray/
COPY --from=xray-server /server-xray/xray /usr/local/bin/xray
COPY --from=rosenpass /usr/local/bin/rosenpass /usr/local/bin/rosenpass
WORKDIR /src
COPY . /src
COPY --from=binaries /src/dist /src/dist
COPY --from=binaries /out/router-vpn-enrollment-supervisor /usr/local/bin/router-vpn-enrollment-supervisor
COPY --from=binaries /src/dist/router-vpn-agent-linux-${TARGETARCH} /usr/local/bin/router-vpn-enrollment-manager
COPY --from=dnsproxy /dns-dist /src/dist
COPY --from=xray /xray /src/dist/xray
COPY --from=amnezia /amnezia /src/dist/amnezia
# Explicit inputs make an unstaged/partial native artifact a Docker build
# failure, rather than a later incomplete package served by the router.
COPY dist/native-runtime/windows-amd64/ /src/dist/native-runtime/windows-amd64/
COPY dist/native-runtime/windows-arm64/ /src/dist/native-runtime/windows-arm64/
# Mode validators resolve the code-owned runtime, not the private node bundle.
# Keep the receipt and license alongside the native binary; a PATH-only copy
# cannot satisfy the corrected-engine integrity contract.
COPY --from=xray /xray/linux-${TARGETARCH}/ /src/runtime/xray/
COPY server/init/noninteractive.sh /usr/local/bin/router-vpn-init
COPY server/init/entrypoint-v2.sh /usr/local/bin/router-vpn-init-entrypoint
RUN find /src -type f \( -name '*.sh' -o -name '*.py' \) -exec sed -i 's/\r$//' {} + \
 && find /src -type f \( -name '*.sh' -o -name '*.py' \) -exec chmod 0755 {} + \
 && sed -i 's/\r$//' /usr/local/bin/router-vpn-init /usr/local/bin/router-vpn-init-entrypoint \
 && chmod 0755 /usr/local/bin/router-vpn-init /usr/local/bin/router-vpn-init-entrypoint \
 && /bin/bash -n /usr/local/bin/router-vpn-init \
 && /bin/bash -n /usr/local/bin/router-vpn-init-entrypoint \
 && /bin/bash -n /src/server/scripts/apply-runtime.sh \
 && go version \
 && python3 /src/server/scripts/build-download-on-demand.py --verify-desktop-runtimes \
 && python3 /src/client/verify-bundled-xray.py /src/runtime/xray >/dev/null \
 && python3 /src/deploy/build-xray-runtime.py linux/${TARGETARCH} /src/runtime/server-xray --server --verify >/dev/null \
 && python3 /src/deploy/build-server-sing-box.py linux/${TARGETARCH} /usr/local/share/routervpn/server-sing-box --verify --binary /usr/local/bin/sing-box >/dev/null \
 && /usr/local/bin/rosenpass --version >/dev/null \
 && command -v qrencode >/dev/null \
 && command -v sysctl >/dev/null \
 && command -v iptables-legacy >/dev/null \
 && command -v ip6tables-legacy >/dev/null \
 && test -x /src/server/scripts/generate-transports.sh \
 && test -x /src/server/scripts/generate-xray-pq.sh \
 && test -x /src/server/scripts/generate-setup-assets.py \
 && test -x /src/server/scripts/generate-aux-proxies.py \
 && test -x /src/server/scripts/create-bundle-json.py \
 && test -x /src/server/scripts/apply-runtime.sh \
 && test -x /src/server/scripts/build-download-on-demand.py \
 && test -x /src/server/scripts/download-broker.py \
 && test -f /src/dist/router-vpn-start-layer-relay-linux-amd64 \
 && test -f /src/dist/router-vpn-start-layer-relay-linux-arm64 \
 && test -f /src/dist/router-vpn-start-layer-relay-darwin-amd64 \
 && test -f /src/dist/router-vpn-start-layer-relay-darwin-arm64 \
 && test -f /src/dist/router-vpn-start-layer-relay-windows-amd64.exe \
 && test -f /src/dist/router-vpn-start-layer-relay-windows-arm64.exe \
 && test -f /src/dist/RouterVPN-amd64.exe \
 && test -f /src/dist/RouterVPN-arm64.exe \
 && test -f /src/dist/RouterVPNPortable-amd64.exe \
 && test -f /src/dist/RouterVPNPortable-arm64.exe \
 && test -f /src/dist/RouterVPNPortableCore-amd64.exe \
 && test -f /src/dist/RouterVPNPortableCore-arm64.exe \
 && test -f /src/dist/router-vpn-update-windows-amd64.exe \
 && test -f /src/dist/router-vpn-update-windows-arm64.exe \
 && test -f /src/dist/RouterVPNSetupRuntime-amd64.exe \
 && test -f /src/dist/RouterVPNSetupRuntime-arm64.exe
ENTRYPOINT ["/bin/bash", "/usr/local/bin/router-vpn-init-entrypoint"]
