FROM golang:1.26.3-bookworm AS go-build
ARG AWG_GO_COMMIT=08fe3d33bbb116be09a6183d02609311b8b0c9e8
ARG AWG_GO_SHA256=e33d8a62928222592df23b75356d79e0ea6b590943cbe3a4cfcdf9c357bb416e
RUN apt-get -o Acquire::Retries=5 update \
 && apt-get -o Acquire::Retries=5 install -y --no-install-recommends ca-certificates curl gzip tar gcc libc6-dev python3 \
 && rm -rf /var/lib/apt/lists/*
COPY deploy/prepare-amnezia-timers.py deploy/prepare-server-amnezia-timers.py /opt/routervpn-build/deploy/
COPY mobile/amneziatimers/timers_test.go.tmpl /opt/routervpn-build/mobile/amneziatimers/timers_test.go.tmpl
WORKDIR /src/amneziawg-go
RUN set -eux; \
    mkdir -p /out; \
    fetch_tar() { \
      out="$1"; shift; \
      for url in "$@"; do \
        if curl -fL --retry 5 --retry-all-errors --retry-delay 2 "$url" -o "$out"; then return 0; fi; \
      done; \
      return 1; \
    }; \
    fetch_tar /tmp/amneziawg-go.tar.gz \
      "https://codeload.github.com/amnezia-vpn/amneziawg-go/tar.gz/${AWG_GO_COMMIT}" \
      "https://github.com/amnezia-vpn/amneziawg-go/archive/${AWG_GO_COMMIT}.tar.gz"; \
    printf '%s  %s\n' "$AWG_GO_SHA256" /tmp/amneziawg-go.tar.gz | sha256sum -c -; \
    tar -xzf /tmp/amneziawg-go.tar.gz -C /src/amneziawg-go --strip-components=1; \
    rm -f /tmp/amneziawg-go.tar.gz; \
    python3 /opt/routervpn-build/deploy/prepare-server-amnezia-timers.py /src/amneziawg-go --revision "${AWG_GO_COMMIT}"; \
    go mod download; \
    go mod verify; \
    go test -race -count=1 -timeout=30s ./device -run '^TestRouterVPNAmneziaTimer'; \
    python3 /opt/routervpn-build/deploy/prepare-server-amnezia-timers.py /src/amneziawg-go --revision "${AWG_GO_COMMIT}" --verify; \
    CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -v -o /out/amneziawg-go .

FROM debian:bookworm AS tools-build
ARG AWGTOOLS_COMMIT=ee0f0a9aa34ff0a0da4b3433b9512781cfe02843
ARG AWGTOOLS_SHA256=22438f231d39ea27e4bdc69707ec3103357f3cecc9ad3eecba18a61e5b39c9b9
RUN apt-get -o Acquire::Retries=5 update \
 && apt-get -o Acquire::Retries=5 install -y --no-install-recommends ca-certificates curl gzip tar make gcc libc6-dev pkg-config linux-libc-dev \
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
RUN apt-get -o Acquire::Retries=5 update \
 && apt-get -o Acquire::Retries=5 install -y --no-install-recommends bash iproute2 iptables nftables openresolv procps ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=go-build /out/amneziawg-go /usr/local/bin/amneziawg-go
COPY --from=tools-build /src/amneziawg-tools/src/wg /usr/bin/awg
COPY --from=tools-build /src/amneziawg-tools/src/wg-quick/linux.bash /usr/bin/awg-quick
COPY server/awg2/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh /usr/bin/awg /usr/bin/awg-quick \
 && /bin/bash -n /entrypoint.sh \
 && command -v iptables-legacy >/dev/null \
 && command -v ip6tables-legacy >/dev/null
ENTRYPOINT ["/entrypoint.sh"]
