FROM golang:1.26.3-alpine AS start-layer-build
WORKDIR /src
COPY go.mod ./
COPY cmd/start-layer-relay ./cmd/start-layer-relay
COPY internal/startwhitening ./internal/startwhitening
COPY cmd/enrollment-supervisor ./cmd/enrollment-supervisor
COPY internal/enrollment ./internal/enrollment
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/router-vpn-start-layer-relay ./cmd/start-layer-relay \
 && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/router-vpn-enrollment-supervisor ./cmd/enrollment-supervisor

FROM rust:1.97.1-bookworm AS overtls-upstream-build
ARG OVERTLS_VERSION=0.3.18
ENV CARGO_TARGET_DIR=/build-target
RUN cargo install overtls --version "${OVERTLS_VERSION}" --locked --root /out \
 && /out/bin/overtls-bin --version >/dev/null

FROM overtls-upstream-build AS overtls-build
COPY server/aux-proxies/overtls_udp_flows.rs /src/routervpn_udp.rs
COPY server/aux-proxies/patches/overtls-preserve-selected-dns.patch /patches/overtls-preserve-selected-dns.patch
RUN echo "95c0114f8bf45996d3e53c0f66ae623c46057d201d8f308f5f4c7ed15c4b3f58  /patches/overtls-preserve-selected-dns.patch" | sha256sum --check - \
 && printf 'eff87b0b843290b3dfbc436277a22d34359c5e66a857f907c8167bc86e102283  %s\n' "${CARGO_HOME}/registry/cache/"*/"overtls-${OVERTLS_VERSION}.crate" | sha256sum --check - \
 && mkdir -p /src \
 && cp -a "${CARGO_HOME}/registry/src/"*/"overtls-${OVERTLS_VERSION}" /src/overtls-production \
 && git -C /src/overtls-production apply --check /patches/overtls-preserve-selected-dns.patch \
 && git -C /src/overtls-production apply /patches/overtls-preserve-selected-dns.patch \
 && cp /src/routervpn_udp.rs /src/overtls-production/src/routervpn_udp.rs \
 && cargo test --manifest-path /src/overtls-production/Cargo.toml --locked --offline --release --lib same_peer_keeps_simultaneous_clients_separate \
 && cargo install --path /src/overtls-production --locked --offline --force --root /out

FROM debian:bookworm AS ssr-build
ARG SSR_COMMIT=227127c4bc5a6555e0556693d084c96860e75b5e
COPY server/aux-proxies/patches/ssr-stable-obfs-layout.patch /patches/ssr-stable-obfs-layout.patch
COPY server/aux-proxies/patches/ssr-openssl-aes-stream.patch /patches/ssr-openssl-aes-stream.patch
COPY server/aux-proxies/patches/ssr-stream-backpressure.patch /patches/ssr-stream-backpressure.patch
COPY server/aux-proxies/patches/ssr-tcp-nodelay.patch /patches/ssr-tcp-nodelay.patch
COPY server/aux-proxies/patches/ssr-auth-server-cursor.patch /patches/ssr-auth-server-cursor.patch
COPY server/aux-proxies/patches/ssr-auth-hmac-borrowed.patch /patches/ssr-auth-hmac-borrowed.patch
COPY server/aux-proxies/test-ssr-obfs-abi.sh /tests/test-ssr-obfs-abi.sh
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential autoconf automake cmake git libtool pkg-config ca-certificates libssl-dev \
 && rm -rf /var/lib/apt/lists/* \
 && git init /src/ssr \
 && git -C /src/ssr remote add origin https://github.com/ShadowsocksR-Live/shadowsocksr-native.git \
 && git -C /src/ssr fetch --depth 1 origin "${SSR_COMMIT}" \
 && git -C /src/ssr checkout --detach FETCH_HEAD \
 && test "$(git -C /src/ssr rev-parse HEAD)" = "${SSR_COMMIT}" \
 && git -C /src/ssr submodule update --init --recursive --depth 1 \
 && echo "245edf8e21b2dd9d3dda4a5270b2f74a19081212fe1f92162760903bf84b6820  /patches/ssr-stable-obfs-layout.patch" | sha256sum --check - \
 && git -C /src/ssr apply --check /patches/ssr-stable-obfs-layout.patch \
 && git -C /src/ssr apply /patches/ssr-stable-obfs-layout.patch \
 && echo "f7e8488af35b19a7c5a287b941d9f0a07a339d171049eaead5b5a27f22c6947e  /patches/ssr-openssl-aes-stream.patch" | sha256sum --check - \
 && git -C /src/ssr apply --check /patches/ssr-openssl-aes-stream.patch \
 && git -C /src/ssr apply /patches/ssr-openssl-aes-stream.patch \
 && echo "d6e6e913acbe63e76e71ee46fe237f3e47e4fd0152972edabb829aa0aa8e9d49  /patches/ssr-stream-backpressure.patch" | sha256sum --check - \
 && git -C /src/ssr apply --check /patches/ssr-stream-backpressure.patch \
 && git -C /src/ssr apply /patches/ssr-stream-backpressure.patch \
 && echo "5d548793819c6c1b6f80282ef121a05437df345e06b84ab79485a35c5db1c07b  /patches/ssr-tcp-nodelay.patch" | sha256sum --check - \
 && git -C /src/ssr apply --check /patches/ssr-tcp-nodelay.patch \
 && git -C /src/ssr apply /patches/ssr-tcp-nodelay.patch \
 && echo "8bec89d08f16b4f728cc8ce0a9c8ffd3919dd1251cf03c0b204383dd111d61c6  /src/ssr/src/obfs/auth.c" | sha256sum --check - \
 && echo "18f7a0a25953022119243add64c13ee6fb318e522b8045cd553ed0480da02db6  /patches/ssr-auth-server-cursor.patch" | sha256sum --check - \
 && git -C /src/ssr apply --check /patches/ssr-auth-server-cursor.patch \
 && git -C /src/ssr apply /patches/ssr-auth-server-cursor.patch \
 && echo "01f8422cf390db4a13541dabe34fad259a395ae7ee0e373d0012fbbb60dc0fe1  /src/ssr/src/obfs/auth.c" | sha256sum --check - \
 && echo "3a70a1dec356a6b8e7dd47d3bc7324e5e2f68981c4dfb1ca1c596511314c559e  /src/ssr/src/encrypt.c" | sha256sum --check - \
 && echo "7d49ab22906e98fd65892b6417fa7b1a6c8d48cd29fa3f07da9a21cceb2dfd24  /src/ssr/src/encrypt.h" | sha256sum --check - \
 && echo "adb54857d4078c71578d765517efcd5adf9907f1c50e0e3197177c1605c955d3  /patches/ssr-auth-hmac-borrowed.patch" | sha256sum --check - \
 && git -C /src/ssr apply --check /patches/ssr-auth-hmac-borrowed.patch \
 && git -C /src/ssr apply /patches/ssr-auth-hmac-borrowed.patch \
 && echo "0608d39cabd6ab437aac1fee4dc85857071367b9c5cda53dc7b566e0decc1f60  /src/ssr/src/obfs/auth.c" | sha256sum --check - \
 && echo "504ed4f7429efefc8f9a721426f4231310c8967c9535af332f21bee9fbe2950c  /src/ssr/src/encrypt.c" | sha256sum --check - \
 && echo "bb9eca415ed8078230771b3fe43b64f6f70a501a63a16a0c672a057b14a10ac2  /src/ssr/src/encrypt.h" | sha256sum --check - \
 && cmake -S /src/ssr -B /src/ssr/build -DCMAKE_BUILD_TYPE=Release -DROUTERVPN_OPENSSL_AES=ON -DOPENSSL_USE_STATIC_LIBS=TRUE \
 && sh /tests/test-ssr-obfs-abi.sh /src/ssr /src/ssr/build \
 && cmake --build /src/ssr/build --parallel 2 \
 && strip --strip-unneeded /src/ssr/build/src/ssr-server \
 && test -x /src/ssr/build/src/ssr-server \
 && /src/ssr/build/src/ssr-server -h >/dev/null 2>&1

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=start-layer-build /out/router-vpn-start-layer-relay /usr/local/bin/router-vpn-start-layer-relay
COPY --from=start-layer-build /out/router-vpn-enrollment-supervisor /usr/local/bin/router-vpn-enrollment-supervisor
COPY --from=overtls-build /out/bin/overtls-bin /usr/local/bin/overtls-bin
COPY --from=ssr-build /src/ssr/build/src/ssr-server /usr/local/bin/ssr-server
COPY --from=ssr-build /usr/share/doc/libssl-dev/copyright /usr/share/licenses/ssr-server/OpenSSL-COPYRIGHT
COPY --from=ssr-build /usr/share/common-licenses/Apache-2.0 /usr/share/licenses/ssr-server/Apache-2.0
COPY --chmod=0755 server/aux-proxies/entrypoint.sh /usr/local/bin/router-vpn-aux-proxies
RUN /usr/local/bin/router-vpn-start-layer-relay -h >/dev/null \
 && /usr/local/bin/overtls-bin --version >/dev/null \
 && /usr/local/bin/ssr-server -h >/dev/null 2>&1
ENTRYPOINT ["/usr/local/bin/router-vpn-aux-proxies"]
