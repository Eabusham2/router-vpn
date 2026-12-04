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
COPY --from=engine /out/sing-box /out/libcronet.so /usr/local/bin/
COPY --from=engine /out/LICENSE /usr/local/share/licenses/sing-box/LICENSE
LABEL io.aiboardvpn.engine.name="sing-box" io.aiboardvpn.engine.version="1.14.7" \
      io.aiboardvpn.engine.source="https://github.com/SagerNet/sing-box/releases/tag/v1.14.7"
ENTRYPOINT ["/usr/local/bin/sing-box"]
