# syntax=docker/dockerfile:1

ARG KIND=services
ARG USERNAME=codeclarity
ARG PLUGINNAME=ai-scan

# TOOLS: ripgrep, Semgrep and the Semgrep rules, checked against pinned sha256 sums.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS tools
ARG TARGETARCH
ARG RIPGREP_VERSION=16.0.0
ARG SEMGREP_VERSION=1.188.0
ARG RULES_COMMIT=a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2
ARG RULES_SHA256=e5a7ec33035fc7707b87385cb99e1228c76b1604efe5439e92891f3005714cc3
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip && rm -rf /var/lib/apt/lists/*
WORKDIR /build
RUN set -eu; \
    case "$TARGETARCH" in \
      arm64) RG_ARCH=aarch64; RG_SHA=374f1886be881e8e8683d7107278f7af1b6017fda75eb97de71f5783f42b0110; \
             SG_URL=https://files.pythonhosted.org/packages/23/4e/53440a11d62a050753c9090cf0be6a0f961a3488c728e57ebd0e86bea479/semgrep-1.188.0-cp310.cp311.cp312.cp313.cp314.py310.py311.py312.py313.py314-none-manylinux_2_34_aarch64.whl; \
             SG_SHA=6ed5b3ab6542d5b6ca29d44e227362160427ab13019c52a03ebfcc8f63c4087d ;; \
      amd64) RG_ARCH=x86_64; RG_SHA=54268ab4643c00a290a29b0086066d64b3f56236dd805ec64629a86f9bd29fd0; \
             SG_URL=https://files.pythonhosted.org/packages/ed/65/715c17c2935bb772091052a06addcf49988391eaebb6bf3375fb4ad41fe7/semgrep-1.188.0-cp310.cp311.cp312.cp313.cp314.py310.py311.py312.py313.py314-none-manylinux_2_34_x86_64.whl; \
             SG_SHA=3f735055464fd2d3737b479d4e965d47e93803c59c872678efce552e84c69d9f ;; \
      *) echo "no pinned tool builds for $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    mkdir -p /opt/ai-scan/bin /opt/ai-scan/semgrep /opt/ai-scan/rules; \
    curl -fsSL -o rg.tar.gz "https://github.com/BurntSushi/ripgrep/releases/download/${RIPGREP_VERSION}/ripgrep-${RIPGREP_VERSION}-${RG_ARCH}-unknown-linux-musl.tar.gz"; \
    echo "$RG_SHA  rg.tar.gz" | sha256sum -c -; \
    tar -xzf rg.tar.gz --no-same-owner; cp ripgrep-*/rg /opt/ai-scan/bin/rg; \
    curl -fsSL -o semgrep.whl "$SG_URL"; \
    echo "$SG_SHA  semgrep.whl" | sha256sum -c -; \
    prefix="semgrep-${SEMGREP_VERSION}.data/purelib/semgrep/bin"; \
    unzip -q semgrep.whl "$prefix/semgrep-core" "$prefix/libs/*"; \
    cp -r "$prefix"/. /opt/ai-scan/semgrep/; ln -s semgrep-core /opt/ai-scan/semgrep/osemgrep; \
    curl -fsSL -o rules.tar.gz "https://codeload.github.com/semgrep/semgrep-rules/tar.gz/${RULES_COMMIT}"; \
    echo "$RULES_SHA256  rules.tar.gz" | sha256sum -c -; \
    tar -xzf rules.tar.gz --no-same-owner; \
    cd semgrep-rules-*; \
    find javascript typescript -type f \( -name '*.yaml' -o -name '*.yml' \) -exec cp --parents {} /opt/ai-scan/rules/ \; ; \
    cd /opt/ai-scan/rules; \
    RULESET=$(find . -type f | sed 's|^\./||' | sort | xargs sha256sum | sort | sha256sum | cut -d' ' -f1); \
    printf '{"ripgrep":{"version":"%s","sha256":"%s"},"semgrep":{"version":"%s","sha256":"%s"},"semgrepRules":{"repository":"https://github.com/semgrep/semgrep-rules","commit":"%s","archiveSha256":"%s","folders":["javascript","typescript"],"ruleSetSha256":"%s"}}\n' \
      "$RIPGREP_VERSION" "$RG_SHA" "$SEMGREP_VERSION" "$SG_SHA" "$RULES_COMMIT" "$RULES_SHA256" "$RULESET" > /opt/ai-scan/pins.json; \
    /opt/ai-scan/bin/rg --version >/dev/null

# BUILD IMAGE
FROM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS plugin-build
ARG KIND
ARG PLUGINNAME
ARG DIRNAME=
COPY . /codeclarity_src
RUN DIR="${DIRNAME:-${PLUGINNAME}}" && \
    if [ -d "/codeclarity_src/${KIND}/$DIR" ]; then \
      mv /codeclarity_src /codeclarity; \
      if [ "$DIR" != "${PLUGINNAME}" ]; then \
        ln -s "$DIR" "/codeclarity/${KIND}/${PLUGINNAME}"; \
      fi; \
    else \
      mkdir -p /codeclarity/${KIND} && \
      mv /codeclarity_src /codeclarity/${KIND}/${PLUGINNAME} && \
      rm -f /codeclarity/${KIND}/${PLUGINNAME}/go.work; \
    fi
WORKDIR /codeclarity/${KIND}/${PLUGINNAME}
RUN apk update && apk upgrade --no-cache
RUN apk add git
RUN CGO_ENABLED=0 go build -o service-ai-scan .

# DEV IMAGE: the worker hot-reloads with air; the tools container runs the binary built here.
FROM golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS plugin-dev
ARG KIND
ARG PLUGINNAME
ARG USERNAME
RUN go install github.com/air-verse/air@v1.64.5
COPY --from=tools /opt/ai-scan /opt/ai-scan
COPY --from=plugin-build /codeclarity/${KIND}/${PLUGINNAME}/rules/edge.yaml /opt/ai-scan/edge-rules/edge.yaml
COPY --from=plugin-build /codeclarity/${KIND}/${PLUGINNAME}/service-ai-scan /usr/local/bin/service-ai-scan
RUN useradd -m -u 1000 ${USERNAME} && \
    mkdir -p /records /scratch /run/ai-scan-tools && \
    chown ${USERNAME}:${USERNAME} /records /scratch /run/ai-scan-tools
WORKDIR /codeclarity/${KIND}/${PLUGINNAME}
CMD ["air", "-c", ".air.toml"]

# PRODUCTION IMAGE: both containers run it, the tools one with "tools-server".
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS plugin
ARG KIND
ARG USERNAME
ARG PLUGINNAME
COPY --from=tools /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=tools /opt/ai-scan /opt/ai-scan
COPY --from=plugin-build /codeclarity/${KIND}/${PLUGINNAME}/rules/edge.yaml /opt/ai-scan/edge-rules/edge.yaml
RUN useradd -m -u 1000 ${USERNAME} && \
    mkdir -p /records /scratch /run/ai-scan-tools && \
    chown ${USERNAME}:${USERNAME} /records /scratch /run/ai-scan-tools
USER ${USERNAME}
WORKDIR /home/${USERNAME}/${PLUGINNAME}
COPY --from=plugin-build --chown=codeclarity:codeclarity /codeclarity/${KIND}/${PLUGINNAME}/service-ai-scan .
COPY --from=plugin-build --chown=codeclarity:codeclarity /codeclarity/${KIND}/${PLUGINNAME}/config.json .
ENTRYPOINT [ "./service-ai-scan" ]
