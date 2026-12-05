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

FROM --platform=$BUILDPLATFORM debian:bookworm-slim AS engine
ARG TARGETARCH
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl gzip tar \
 && rm -rf /var/lib/apt/lists/*
COPY server/sing-box/install-release.sh /usr/local/bin/install-sing-box-release
RUN sh /usr/local/bin/install-sing-box-release "$TARGETARCH" /out

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends bash ca-certificates tzdata nftables \
 && rm -rf /var/lib/apt/lists/*
COPY --from=engine /out/libcronet.so /usr/local/bin/
COPY --from=patched-singbox /patched/sing-box /usr/local/bin/
COPY --from=patched-singbox /patched/SING-BOX-RUNTIME.json /patched/BUILDINFO.txt /patched/SING-BOX-LICENSE /usr/local/share/routervpn/server-sing-box/
COPY --from=engine /out/LICENSE /usr/local/share/licenses/sing-box/LICENSE
LABEL io.aiboardvpn.engine.name="sing-box" io.aiboardvpn.engine.version="1.14.7" \
      io.aiboardvpn.engine.source="https://github.com/SagerNet/sing-box/tree/36c518d82febfc36a2ce65ab5557ab14948e9afa" \
      io.aiboardvpn.engine.patch="hysteria2-transformed-udp" io.aiboardvpn.engine.official-binary="false"
ENTRYPOINT ["/usr/local/bin/sing-box"]
