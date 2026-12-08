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
# Cloud / AD toolset: awscli v2, google-cloud-sdk, azure-cli and kubectl (official
# arch-mapped installers); redis-tools, snmp, nfs-common, smbclient, ldap-utils,
# enum4linux-ng, freerdp3-x11, socat, swaks, onesixtyone, ssh-audit and mongosh;
# cloudfox, interactsh-client and chisel (Go, built in the gotools stage); the
# Python tools (impacket, netexec, pacu, roadrecon, certipy-ad, kube-hunter,
# cloud_enum, jwt_tool) live in a dedicated /opt/pentest-venv to avoid PEP 668.
#
# CVE mitigation: vim (CVE-2026-73078) and telnet stay uninstalled; `apt-get
# upgrade -y` patches packaged CVEs such as expat (CVE-2026-115506).
# whois is installed (operator risk-accepted 2026-12-09) so the vuln-first
# self-scan source can expand attested ASNs to their announced CIDRs via RADb.

FROM golang:bookworm@sha256:972b4110ba0f47539a975c31e52c64765e1ff19f2d74469ae4a595c6676e80a5 AS gotools
ENV GOTOOLCHAIN=auto CGO_ENABLED=0
# Scanner versions are pinned so the image is reproducible; bump them deliberately.
RUN go install -trimpath -ldflags="-s -w" \
      github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1 \
    && go install -trimpath \
      github.com/ffuf/ffuf/v2@v2.1.0 \
    && go install -trimpath -ldflags="-s -w" \
      github.com/BishopFox/cloudfox@v1.17.0 \
    && go install -trimpath \
      github.com/projectdiscovery/interactsh/cmd/interactsh-client@v1.4.1 \
    && go install -trimpath -ldflags="-s -w" \
      github.com/jpillora/chisel@v1.13.0

# Lightweight CI target: validates every repository-provided release artifact
# without provisioning the production scanner toolchain on a constrained runner.
FROM scratch AS ci-verify
ARG TARGETARCH
COPY dist/${TARGETARCH}/forge /app/forge
COPY start.sh /app/start.sh
COPY skills/ /app/skills/

FROM kalilinux/kali-rolling@sha256:4be87f78671419c13dcf4f207ead1cfc0de178ea281b3f69c0f49b69ba4e79b1
ARG TARGETARCH
ARG WITH_METASPLOIT=0

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates openssl ripgrep curl wget git jq unzip whois \
      dnsutils iputils-ping netcat-openbsd nmap \
      sqlmap hydra john gobuster nikto wpscan wordlists \
      redis-tools snmp nfs-common smbclient ldap-utils enum4linux-ng \
      freerdp3-x11 socat swaks onesixtyone ssh-audit azure-cli \
      python3 nodejs npm python3-venv python3-dev \
      build-essential libssl-dev libffi-dev docker-cli \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/*
# Playwright MCP/CLI and the Chromium runtime are preinstalled so the runtime never downloads them.
# Versions pinned for reproducibility; browsers are installed explicitly below, so
# install scripts are not needed. Bump them deliberately.
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright
RUN npm install -g --ignore-scripts \
      @playwright/mcp@0.0.83 @playwright/cli@0.1.22 playwright@1.64.1 \
      @google/gemini-cli@0.68.0 @mariozechner/pi-coding-agent@0.73.1 \
    && npm cache clean --force \
    && rm -rf /root/.npm \
    && playwright-cli --help && gemini --version && pi --version \
    && playwright install --with-deps chromium \
    && rev="$(ls -d /opt/ms-playwright/chromium-* 2>/dev/null | head -n 1)" \
    && if [ -n "$rev" ] && [ ! -d /opt/ms-playwright/chromium-1247 ]; then ln -s "$rev" /opt/ms-playwright/chromium-1247; fi \
    && mkdir -p /opt/google/chrome \
    && if [ -n "$rev" ]; then printf '#!/bin/sh\nexec "%s/chrome-linux64/chrome" --no-sandbox "$@"\n' "$rev" > /opt/google/chrome/chrome && chmod 755 /opt/google/chrome/chrome; fi \
    && chmod -R 755 /opt/ms-playwright \
    && rm -rf /var/lib/apt/lists/*
# Static Go tools from the builder stage.
COPY --from=gotools /go/bin/nuclei /go/bin/ffuf /go/bin/cloudfox \
     /go/bin/interactsh-client /go/bin/chisel /usr/local/bin/
# Metasploit is opt-in so the default image stays lean and the failure mode stays testable.
RUN if [ "$WITH_METASPLOIT" = "1" ]; then \
      set -eux; \
      apt-get update; \
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        -o Dpkg::Options::=--force-confold metasploit-framework; \
      rm -rf /var/lib/apt/lists/*; \
    fi
# Official arch-mapped installers for the cloud CLIs. TARGETARCH is the Docker
# build arg, so amd64 and arm64 resolve to their upstream names explicitly.
RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) AWS_ARCH=x86_64; GCLOUD_ARCH=x86_64; KUBECTL_ARCH=amd64; MONGO_ARCH=x64; GH_ARCH=amd64; GH_SHA=4c806978ffce1cec70853302a56d70ac6da4f19bae7adca4e1a8ab00633dd91d ;; \
      arm64) AWS_ARCH=aarch64; GCLOUD_ARCH=arm; KUBECTL_ARCH=arm64; MONGO_ARCH=arm64; GH_ARCH=arm64; GH_SHA=ee32df2323c8847f5fac6cb6b4b69ca75828e9329a8f22f677021f7b3306ce63 ;; \
      *) echo "unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    tmp="$(mktemp -d)"; cd "${tmp}"; \
    curl -fsSLo awscli.zip "https://awscli.amazonaws.com/awscli-exe-linux-${AWS_ARCH}-2.39.1.zip"; \
    unzip -q awscli.zip; \
    ./aws/install --bin-dir /usr/local/bin --install-dir /usr/local/aws-cli; \
    curl -fsSLo gcloud.tar.gz "https://dl.google.com/dl/cloudsdk/channels/rapid/downloads/google-cloud-cli-591.0.0-linux-${GCLOUD_ARCH}.tar.gz"; \
    tar -xzf gcloud.tar.gz -C /opt; \
    /opt/google-cloud-sdk/install.sh --quiet --usage-reporting false --path-update false --command-completion false; \
    curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/v1.37.2/bin/linux/${KUBECTL_ARCH}/kubectl"; \
    chmod +x /usr/local/bin/kubectl; \
    curl -fsSLo mongosh.tgz "https://downloads.mongodb.com/compass/mongosh-2.14.0-linux-${MONGO_ARCH}.tgz"; \
    mkdir -p /opt/mongosh; \
    tar -xzf mongosh.tgz -C /opt/mongosh --strip-components=1; \
    ln -s /opt/mongosh/bin/mongosh /usr/local/bin/mongosh; \
    curl -fsSLo gh.tgz "https://github.com/cli/cli/releases/download/v2.103.3/gh_2.103.3_linux_${GH_ARCH}.tar.gz"; \
    echo "${GH_SHA}  gh.tgz" | sha256sum -c -; \
    tar -xzf gh.tgz --strip-components=2 -C /usr/local/bin "gh_2.103.3_linux_${GH_ARCH}/bin/gh"; \
    chmod +x /usr/local/bin/gh; \
    rm -rf "${tmp}"
ENV PATH="/opt/google-cloud-sdk/bin:${PATH}"
# Python toolset in a venv: Kali's system Python is PEP 668 managed and must
# stay untouched for azure-cli. Versions are pinned; NetExec's own PyPI
# distribution does not exist, so it is installed from the tagged upstream repo
# without deps and its declared dependency set is pinned explicitly below.
ENV PATH="/opt/pentest-venv/bin:${PATH}"
RUN python3 -m venv /opt/pentest-venv \
    && pip install --no-cache-dir --no-deps \
         "netexec @ git+https://github.com/Pennyw0rth/NetExec@v1.5.1" \
    && pip install --no-cache-dir \
         'aardwolf==0.2.16' 'argcomplete==3.6.3' 'asyauth==0.0.23' 'beautifulsoup4==4.13.5' \
         'bloodhound-ce==1.9.1' 'dploot==4.1.3' 'dsinternals==1.2.5' 'impacket==0.13.1' \
         'jwt==1.4.0' 'lsassy==3.1.16' 'masky==0.2.1' 'minikerberos==0.4.9' 'neo4j==6.4.1' \
         'paramiko==5.1.0' 'pefile==2024.8.26' 'pyasn1-modules==0.4.2' 'pylnk3==0.4.3' \
         'pypsrp==0.9.1' 'pypykatz==0.6.13' 'python-dateutil==2.9.0.post0' \
         'python-libnmap==0.7.3' 'pycryptodomex==3.24.1' 'ratelimit==2.2.1' \
         'requests==2.32.5' 'rich==15.0.0' 'sqlalchemy==2.0.55' 'termcolor==3.3.0' \
         'terminaltables==3.1.10' 'xmltodict==1.0.4' 'certipy-ad==5.1.0' \
         'dnspython==2.7.0' 'requests-futures==1.1.0' \
         "oscrypto @ git+https://github.com/wbond/oscrypto@76bfdcb7285d856c44f8d0fbafe0ecca1c6d2f8b" \
         "pynfsclient @ git+https://github.com/Pennyw0rth/NfsClient@730650439f12eb8b7d9f61c0019840e29cba4b77" \
         'pacu==1.7.0' 'roadrecon==2.0.0' 'kube-hunter==0.6.8' \
    && ln -sf /opt/pentest-venv/bin/secretsdump.py /usr/local/bin/impacket-secretsdump \
    && test -f /opt/pentest-venv/bin/secretsdump.py \
    && rm -f /opt/pentest-venv/bin/aws \
    && apt-get purge -y build-essential python3-dev libssl-dev libffi-dev \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*
# Kali's /etc/profile rebuilds PATH for login shells (sh -lc / bash -l), dropping
# the ENV entries above; re-append the venv and gcloud bins for that surface.
RUN printf '%s\n' 'export PATH="/opt/pentest-venv/bin:/opt/google-cloud-sdk/bin:$PATH"' \
      'export PLAYWRIGHT_BROWSERS_PATH="/opt/ms-playwright"' > /etc/profile.d/forge-path.sh \
    && chmod 0644 /etc/profile.d/forge-path.sh
# Script-only upstream tools: no PyPI release (cloud_enum) or no package metadata
# (jwt_tool), so vendor the pinned tags and expose the expected command names.
RUN git clone --depth 1 --branch 0.9 https://github.com/initstring/cloud_enum /opt/cloud_enum \
    && git clone --depth 1 --branch v2.3.0 https://github.com/ticarpi/jwt_tool /opt/jwt_tool \
    && rm -rf /opt/cloud_enum/.git /opt/jwt_tool/.git \
    && printf '#!/bin/sh\nexec /opt/pentest-venv/bin/python /opt/cloud_enum/cloud_enum.py "$@"\n' > /opt/cloud_enum/cloud_enum \
    && printf '#!/bin/sh\ncd /opt/jwt_tool\nexec /opt/pentest-venv/bin/python /opt/jwt_tool/jwt_tool.py "$@"\n' > /opt/jwt_tool/jwt_tool \
    && chmod +x /opt/cloud_enum/cloud_enum /opt/jwt_tool/jwt_tool \
    && ln -s /opt/cloud_enum/cloud_enum /usr/local/bin/cloud_enum \
    && ln -s /opt/jwt_tool/jwt_tool /usr/local/bin/jwt_tool
WORKDIR /app
# Prebuilt binary for this architecture (dist/amd64/forge or dist/arm64/forge).
COPY dist/${TARGETARCH}/forge /app/forge
# Supervisor that restarts on crash and forwards SIGTERM (docker stop only signals PID 1).
COPY start.sh /app/start.sh
RUN chmod +x /app/forge /app/start.sh
COPY skills/ /app/skills/
# Curated, self-authored nuclei exposure pack (see skills/nuclei-templates/README.md).
COPY skills/nuclei-templates/ /app/skills/nuclei-templates/
# The optional local BM25 corpus is intentionally excluded from release contexts.
# corpus_search degrades safely unless an operator mounts a separately approved index.
# Official nuclei template collection, cloned at a pinned tag at build time.
# Templates stay out of git; the image is the only place they are materialised.
ARG NUCLEI_TEMPLATES_TAG=v10.5.1
RUN git clone --depth 1 --branch "${NUCLEI_TEMPLATES_TAG}" \
      https://github.com/projectdiscovery/nuclei-templates /opt/nuclei-templates \
    && rm -rf /opt/nuclei-templates/.git \
    && mkdir -p /opt/nuclei-templates/cves \
    && for d in http network code javascript dast headless; do \
         if [ -d "/opt/nuclei-templates/$d/cves" ]; then \
           cp -rs "/opt/nuclei-templates/$d/cves/." /opt/nuclei-templates/cves/ 2>/dev/null || true; \
         fi; \
       done
# Merge the self-authored FORGE pack into the same root so one -t covers both.
COPY skills/nuclei-templates/forge-*.yaml /opt/nuclei-templates/forge/
ENV FORGE_NUCLEI_TEMPLATES=/opt/nuclei-templates
# Every binary the shipped recipes invoke must exist in the image: fail the
# build instead of shipping a release that cannot run its own recipes.
RUN set -eux; \
    for b in bash nmap dig openssl jq curl nikto ffuf nuclei hydra \
             aws gcloud az kubectl docker redis-cli mongosh snmpwalk showmount smbclient \
             ldapsearch enum4linux-ng xfreerdp socat swaks onesixtyone ssh-audit \
             cloudfox interactsh-client impacket-secretsdump netexec pacu roadrecon \
             certipy kube-hunter cloud_enum jwt_tool chisel; do \
      command -v "$b" >/dev/null 2>&1 || { echo "missing required tool: $b"; exit 1; }; \
    done; \
    test -d /opt/nuclei-templates; \
    find /opt/nuclei-templates -name '*.yaml' | head -n 1 | grep -q .; \
    # The credential flow sprays hydra with rockyou; fail the build if the
    # wordlist is absent so the image never ships a non-functional spray.
    test -f /usr/share/wordlists/rockyou.txt -o -f /usr/share/wordlists/rockyou.txt.gz
# Non-root container user (uid 1000) needs writable HOME cache and configuration directories.
# /opt/nuclei-templates is owned by uid 1000 too so the runtime template
# refresher (nuclei -ut) can update the baked snapshot in place.
RUN mkdir -p /home/bryan/.cache /home/bryan/.config /home/bryan/.local/share /home/bryan/.local/bin \
    && chown -R 1000:1000 /home/bryan \
    && chown -R 1000:1000 /opt/nuclei-templates
# Persistence point for data/ (SQLite + jwt.key)
VOLUME ["/app/data"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
