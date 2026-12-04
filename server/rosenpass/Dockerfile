FROM golang:1.26.3-alpine AS enrollment-build
WORKDIR /src
COPY go.mod ./
COPY cmd/enrollment-supervisor ./cmd/enrollment-supervisor
COPY internal/enrollment ./internal/enrollment
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/router-vpn-enrollment-supervisor ./cmd/enrollment-supervisor

FROM ghcr.io/rosenpass/rosenpass:sha-00569eb AS rosenpass

FROM debian:bookworm AS tools-build
ARG AWGTOOLS_COMMIT=ee0f0a9aa34ff0a0da4b3433b9512781cfe02843
ARG AWGTOOLS_SHA256=22438f231d39ea27e4bdc69707ec3103357f3cecc9ad3eecba18a61e5b39c9b9
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl gzip tar make gcc libc6-dev pkg-config linux-libc-dev \
 && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    mkdir -p /src/amneziawg-tools; \
    fetch_tar() { \
      out="$1"; shift; \
      for url in "$@"; do \
        if curl -fL --retry 5 --retry-all-errors --retry-delay 2 "$url" -o "$out"; then return 0; fi; \
      done; \
      return 1; \
    }; \
    fetch_tar /tmp/amneziawg-tools.tar.gz \
      "https://codeload.github.com/amnezia-vpn/amneziawg-tools/tar.gz/${AWGTOOLS_COMMIT}" \
      "https://github.com/amnezia-vpn/amneziawg-tools/archive/${AWGTOOLS_COMMIT}.tar.gz"; \
    printf '%s  %s\n' "$AWGTOOLS_SHA256" /tmp/amneziawg-tools.tar.gz | sha256sum -c -; \
    tar -xzf /tmp/amneziawg-tools.tar.gz -C /src/amneziawg-tools --strip-components=1; \
    rm -f /tmp/amneziawg-tools.tar.gz; \
    make -C /src/amneziawg-tools/src

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends bash ca-certificates diffutils iproute2 procps wireguard-tools \
 && rm -rf /var/lib/apt/lists/*
COPY --from=rosenpass /usr/local/bin/rosenpass /usr/local/bin/rosenpass
COPY --from=enrollment-build /out/router-vpn-enrollment-supervisor /usr/local/bin/router-vpn-enrollment-supervisor
COPY --from=tools-build /src/amneziawg-tools/src/wg /usr/local/bin/awg
COPY modes/rosenpass-key-watch.sh /usr/local/lib/router-vpn/rosenpass-key-watch.sh
COPY server/rosenpass/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh /usr/local/bin/awg
ENTRYPOINT ["/entrypoint.sh"]
