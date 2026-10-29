# syntax=docker/dockerfile:1
#
# Runtime-only image (nothing is compiled inside it): the prebuilt Linux binary from
# dist/<TARGETARCH>/forge is copied in. CI cross-compiles it (pure Go), so arm64 builds
# only emulate the apt layers.
#
# Local build:
#   cd web && npm run build:static && cd ..
#   mkdir -p server/webui && cp -r web/out server/webui/dist
#   CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/forge ./cmd/forge
#   docker build --build-arg WITH_METASPLOIT=1 -t forge:local .
#
# Base: Kali rolling, because the offensive toolset must be real, not simulated:
# metasploit-framework, nikto, wpscan, sqlmap, hydra, john-jumbo, gobuster and nmap
# ship as first-party packages there. Debian bookworm cannot host metasploit-framework
# (it requires glibc>=2.38, libstdc++6>=13.1 and ruby>=3.3), and pinning those from
# Kali would have replaced the base C runtime. The Forge server itself stays a
# prebuilt static Go binary, so the base swap does not change application behaviour.
#
# Toolset: nmap, dnsutils, iputils-ping, netcat-openbsd, sqlmap, hydra, john,
# gobuster, nikto, wpscan; nuclei + ffuf (Go, built in a throwaway builder stage);
# metasploit-framework behind --build-arg WITH_METASPLOIT=1.
#
# CVE mitigation: vim (CVE-2026-73078), telnet and whois stay uninstalled; `apt-get
# upgrade -y` patches packaged CVEs such as expat (CVE-2026-115506).

FROM golang:bookworm@sha256:972b4110ba0f47539a975c31e52c64765e1ff19f2d74469ae4a595c6676e80a5 AS gotools
ENV GOTOOLCHAIN=auto CGO_ENABLED=0
# Scanner versions are pinned so the image is reproducible; bump them deliberately.
RUN go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1 \
    && go install github.com/ffuf/ffuf/v2@v2.1.0

FROM kalilinux/kali-rolling@sha256:4be87f78671419c13dcf4f207ead1cfc0de178ea281b3f69c0f49b69ba4e79b1
ARG TARGETARCH
ARG WITH_METASPLOIT=0

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates openssl ripgrep curl wget git jq unzip \
      dnsutils iputils-ping netcat-openbsd nmap \
      sqlmap hydra john gobuster nikto wpscan \
      python3 nodejs npm \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/*
# Playwright MCP/CLI and the Chromium runtime are preinstalled so the runtime never downloads them.
# Versions pinned for reproducibility; browsers are installed explicitly below, so
# install scripts are not needed. Bump them deliberately.
RUN npm install -g --ignore-scripts \
      @playwright/mcp@0.0.83 @playwright/cli@0.1.22 playwright@1.64.1 \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && playwright-cli install-browser chrome-for-testing \
    && rm -rf /var/lib/apt/lists/*
# Static Go tools from the builder stage.
COPY --from=gotools /go/bin/nuclei /go/bin/ffuf /usr/local/bin/
# Metasploit is opt-in so the default image stays lean and the failure mode stays testable.
RUN if [ "$WITH_METASPLOIT" = "1" ]; then \
      set -eux; \
      apt-get update; \
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        -o Dpkg::Options::=--force-confold metasploit-framework; \
      rm -rf /var/lib/apt/lists/*; \
    fi
WORKDIR /app
# Prebuilt binary for this architecture (dist/amd64/forge or dist/arm64/forge).
COPY dist/${TARGETARCH}/forge /app/forge
# Supervisor that restarts on crash and forwards SIGTERM (docker stop only signals PID 1).
COPY start.sh /app/start.sh
RUN chmod +x /app/forge /app/start.sh
COPY skills/ /app/skills/
# Curated, self-authored nuclei exposure pack (see skills/nuclei-templates/README.md).
COPY skills/nuclei-templates/ /app/skills/nuclei-templates/
# Official nuclei template collection, cloned at a pinned tag at build time.
# Templates stay out of git; the image is the only place they are materialised.
ARG NUCLEI_TEMPLATES_TAG=v10.5.1
RUN git clone --depth 1 --branch "${NUCLEI_TEMPLATES_TAG}" \
      https://github.com/projectdiscovery/nuclei-templates /opt/nuclei-templates \
    && rm -rf /opt/nuclei-templates/.git
# Merge the self-authored FORGE pack into the same root so one -t covers both.
COPY skills/nuclei-templates/forge-*.yaml /opt/nuclei-templates/forge/
ENV FORGE_NUCLEI_TEMPLATES=/opt/nuclei-templates
# Every binary the shipped recipes invoke must exist in the image: fail the
# build instead of shipping a release that cannot run its own recipes.
RUN set -eux; \
    for b in bash nmap dig openssl jq curl nikto ffuf nuclei; do \
      command -v "$b" >/dev/null 2>&1 || { echo "missing required tool: $b"; exit 1; }; \
    done; \
    test -d /opt/nuclei-templates; \
    find /opt/nuclei-templates -name '*.yaml' | head -n 1 | grep -q .
# Persistence point for data/ (SQLite + jwt.key)
VOLUME ["/app/data"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
