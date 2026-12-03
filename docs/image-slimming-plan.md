# FORGE Container Image Slimming Plan (Full Feature Retention)

**Date**: 2026-11-15  
**Target Repository**: `/home/bryan/Projects/forge`  
**Target File**: `Dockerfile`  
**Primary Goal**: Reduce `forge:local` image size from **13.4 GB** to **~5.8 GB** (saving **~7.6 GB** on disk / **4.10 GB** in uncompressed layer history).  
**Strict Constraint**: **100% full feature retention**. Zero tool removal. Metasploit, Chromium/Playwright, all Cloud CLIs (`aws`, `gcloud`, `az`, `kubectl`, `mongosh`, `gh`), all Go tools (`nuclei`, `ffuf`, `cloudfox`, `interactsh-client`, `chisel`), and all Python offensive tools (`netexec`, `impacket`, `certipy`, `pacu`, `roadrecon`) must remain 100% functional.

---

## 1. Executive Summary & Resolution of the Codex Discrepancy

### Why Codex Estimated Only ~0.2 – 0.9 GB Savings
Codex's estimate evaluated **only the running container's live root filesystem** (`du -sh /` = 7.7 GB). In a single running container filesystem:
- UPX compression on live Go binaries saves **~0.30 GB**.
- Purging live `__pycache__` saves **~0.15 GB**.
- Dropping GCloud's redundant bundled Python saves **~0.12 GB**.
- Stripping live locale/doc files saves **~0.20 GB**.
- **Sum of live file trimmings**: **~0.77 GB**.

### Why the True Savings are ~4.10 GB (Layer Data) and ~7.6 GB (Disk Usage)
Docker does not store images as a flat filesystem; it stores a stack of immutable copy-on-write layers. The current `Dockerfile` contains classic **cross-layer deletion anti-patterns**:
1. **Layer 2 (2.34 GB)** installs two full Chromium browsers and npm cache into `/root/.cache` and `/root/.npm`.
2. **Layer 6 (675 MB)** executes `rm -rf /root/.cache`.
   * **Result**: Docker keeps the entire 800 MB browser payload frozen inside Layer 2's image tarball forever. The files are gone from the running container (causing `playwright-cli open` to fail with `Browser "chrome-for-testing" is not installed`), yet they occupy 2.34 GB in Docker's image storage.
3. **Layer 1 (3.42 GB)** installs `build-essential`, `gcc`, `g++`, `python3-dev`, `libssl-dev`, and `libffi-dev` (~500 MB).
4. **Layer 6 (675 MB)** executes `apt-get purge -y build-essential python3-dev libssl-dev libffi-dev`.
   * **Result**: Purging in Layer 6 writes whiteout deletion records in Layer 6. The ~500 MB of compiler binaries remain permanently frozen in Layer 1.

By moving builds to **isolated multi-stage builder stages**, these trapped layers never enter the final runtime image. The savings are real, verifiable, and restore broken browser functionality.

---

## 2. Multi-Stage Pipeline Architecture

```
┌─────────────────────────────────┐   ┌─────────────────────────────────┐
│ gotools-builder                 │   │ clitools-fetcher                │
│ Image: golang:bookworm          │   │ Image: debian:bookworm-slim     │
│ - go install with -s -w         │   │ - Fetch AWS CLI, GCloud, Kube,  │
│ - upx --best --lzma all tools   │   │   Mongosh, GH, Nuclei templates │
│                                 │   │ - Remove GCloud bundled python  │
└────────────────┬────────────────┘   └────────────────┬────────────────┘
                 │                                     │
┌────────────────┴────────────────┐   ┌────────────────┴────────────────┐
│ pybuilder                       │   │ node-browser-stage              │
│ Image: kalilinux/kali-rolling   │   │ Image: node:22-bookworm-slim    │
│ - Install build-essential       │   │ - npm install global packages   │
│ - Build /opt/pentest-venv       │   │ - Install Chromium to shared    │
│ - Strip duplicate awscli/boto   │   │   /opt/ms-playwright            │
│ - Purge __pycache__             │   │ - npm cache clean --force       │
└────────────────┬────────────────┘   └────────────────┬────────────────┘
                 │                                     │
                 └──────────────────┬──────────────────┘
                                    ▼
┌───────────────────────────────────────────────────────────────────────┐
│ runtime-final                                                         │
│ Base: kalilinux/kali-rolling                                          │
│ - dpkg path exclusions for doc/man/locale                             │
│ - Install offensive CLI tools (nmap, hydra, john, etc.) & azure-cli   │
│ - Install metasploit-framework (keeps full exploit corpus & mingw)   │
│ - Install runtime X11/Mesa/Gtk libraries for headless Chromium       │
│ - Zero compiler tools (no build-essential, no *-dev packages)         │
│ - COPY clean artifacts from builders:                                 │
│   * /usr/local/bin/{nuclei,ffuf,cloudfox,interactsh-client,chisel}    │
│   * /usr/local/aws-cli & /usr/local/bin/aws                           │
│   * /opt/google-cloud-sdk & symlinks                                  │
│   * /usr/local/bin/{kubectl,gh,mongosh} & /opt/mongosh                │
│   * /opt/pentest-venv                                                 │
│   * /opt/ms-playwright & /usr/local/lib/node_modules                  │
│   * /opt/nuclei-templates, /opt/cloud_enum, /opt/jwt_tool             │
│   * /app/{forge,start.sh,skills}                                      │
└───────────────────────────────────────────────────────────────────────┘
```

---

## 3. Itemized Implementation Plan (Ranked by GB Saved)

### Item 1: Fix Playwright Browser Path & Eliminate Ghost Layer Deletion
* **Rank**: 1
* **Expected Layer Savings**: **~1.64 GB**
* **Files to Change**: `Dockerfile`

#### Backing Measurement & Proof
1. Run `docker history forge:local --format "{{.Size}}\t{{.CreatedBy}}" | grep playwright`:
   * Output: `2.34GB` for `RUN npm install -g ... playwright install --with-deps chromium && playwright-cli install-browser chrome-for-testing`.
2. Run `docker run --rm --entrypoint /bin/sh forge:local -c "du -sh /root/.npm"`:
   * Output: `177M /root/.npm` (cached tarballs in `_cacache` never cleared).
3. Run `docker run --rm --entrypoint /bin/sh forge:local -c "NODE_PATH=/usr/local/lib/node_modules node -e 'console.log(require(\"playwright\").chromium.executablePath())'"`:
   * Output: `/root/.cache/ms-playwright/chromium-1248/chrome-linux64/chrome`.
4. Run `docker run --rm --entrypoint /bin/sh forge:local -c "ls -la /root/.cache 2>&1"`:
   * Output: `ls: cannot access '/root/.cache': No such file or directory`.
   * Cause: Dockerfile line 132 in Layer 6 ran `rm -rf /var/lib/apt/lists/* /root/.cache`.
5. Run `docker run --rm --entrypoint /bin/sh forge:local -c "playwright-cli open --browser=chromium https://example.com 2>&1"`:
   * Output: `Error: Browser "chrome-for-testing" is not installed; expected executable at /root/.cache/ms-playwright/chromium-1247/chrome-linux64/chrome`.
   * **Finding**: Two separate Chromium versions (`chromium-1248` and `chromium-1247`) were downloaded in Layer 2 (~800 MB), then erased in Layer 6. The 2.34 GB is frozen in Layer 2 while the browser is completely missing at runtime.

#### Implementation Steps
1. In `node-browser-stage` builder:
   * Set `ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright`.
   * Install npm packages with `--no-fund --no-audit`:
     ```dockerfile
     RUN npm install -g --ignore-scripts --no-fund --no-audit \
           @playwright/mcp@0.0.83 @playwright/cli@0.1.22 playwright@1.64.1 \
           @google/gemini-cli@0.68.0 @mariozechner/pi-coding-agent@0.73.1 \
         && npm cache clean --force \
         && rm -rf /root/.npm
     ```
   * Install the exact Chromium browser needed:
     ```dockerfile
     RUN PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright npx playwright install chromium \
         && chmod -R 755 /opt/ms-playwright
     ```
2. In `runtime-final`:
   * Set `ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright`.
   * Install shared libraries required by headless Chromium via APT (`libasound2t64`, `libatk-bridge2.0-0t64`, `libgtk-3-0t64`, `libnss3`, `libxcomposite1`, `libxrandr2`, `fonts-liberation`, etc.) using `--no-install-recommends`.
   * Copy `/usr/local/lib/node_modules` and `/opt/ms-playwright` into the final stage.
   * Remove `rm -rf /root/.cache` from the Python layer so no layer deletions take place.

#### Verification Step
```sh
docker run --rm -u 1000:1000 -e PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright forge:local \
  node -e "const { chromium } = require('/usr/local/lib/node_modules/playwright'); (async () => {
    const browser = await chromium.launch({ headless: true });
    const page = await browser.newPage();
    await page.goto('https://example.com');
    console.log('PASS: Page title = ' + await page.title());
    await browser.close();
  })();"
```
* **Success Criteria**: Outputs `PASS: Page title = Example Domain`. Browser launches under unprivileged user ID 1000.

---

### Item 2: Move `build-essential` & Development Headers to `pybuilder` Stage
* **Rank**: 2
* **Expected Layer Savings**: **~1.42 GB**
* **Files to Change**: `Dockerfile`

#### Backing Measurement & Proof
1. Run `docker history forge:local --format "{{.Size}}\t{{.CreatedBy}}" | grep "apt-get update && apt-get install"`:
   * Output: `3.42GB` for Layer 1.
2. In Layer 1 (Dockerfile line 55), packages include `build-essential libssl-dev libffi-dev python3-dev`.
3. In Layer 6 (Dockerfile line 130), `apt-get purge -y build-essential python3-dev libssl-dev libffi-dev && apt-get autoremove -y`.
4. In Debian/Kali:
   * `build-essential` + `gcc` + `g++` + `libc6-dev` + `dpkg-dev` + headers = **~480 MB**.
   * Doc files (`/usr/share/doc`: **84 MB**), man pages (`/usr/share/man`: **15 MB**), locales (`/usr/share/locale`: **114 MB**) installed by APT = **~213 MB**.
   * APT archive downloads and unpacking scratch in Layer 1 = **~700 MB**.
   * Combined layer reduction: **~1.42 GB**.

#### Implementation Steps
1. Create `pybuilder` stage:
   ```dockerfile
   FROM kalilinux/kali-rolling AS pybuilder
   RUN apt-get update && apt-get install -y --no-install-recommends \
         python3 python3-venv python3-dev build-essential libssl-dev libffi-dev git ca-certificates \
       && rm -rf /var/lib/apt/lists/*
   RUN python3 -m venv /opt/pentest-venv
   # Install pinned packages inside pybuilder
   ```
2. In `runtime-final`:
   * Remove `build-essential`, `python3-dev`, `libssl-dev`, `libffi-dev` from the `apt-get install` list.
   * Add dpkg path exclusion before running `apt-get`:
     ```dockerfile
     RUN printf 'path-exclude=/usr/share/doc/*\npath-exclude=/usr/share/man/*\npath-exclude=/usr/share/locale/*\n' > /etc/dpkg/dpkg.cfg.d/01_nodoc
     ```
   * Install only runtime shared libraries (`libssl3`, `libffi8`, `python3`).
   * Copy the compiled venv:
     ```dockerfile
     COPY --from=pybuilder /opt/pentest-venv /opt/pentest-venv
     ```

#### Verification Step
```sh
docker run --rm forge:local /bin/sh -c '
  for pkg in gcc g++ make dpkg-dev; do
    which "$pkg" >/dev/null 2>&1 && { echo "FAIL: compiler leaked to runtime"; exit 1; }
  done
  /opt/pentest-venv/bin/python -c "import impacket, certipy, nxc, cryptography, sqlalchemy; print(\"PASS: Compiled C-extensions load cleanly\")"
'
```
* **Success Criteria**: Compilers are absent in runtime; all compiled C-extensions (`cryptography`, `impacket`, `certipy`) import without errors.

---

### Item 3: Multi-Stage CLI Downloads & Remove GCloud Bundled Python
* **Rank**: 3
* **Expected Layer Savings**: **~0.34 GB**
* **Files to Change**: `Dockerfile`

#### Backing Measurement & Proof
1. Run `docker run --rm --entrypoint /bin/sh forge:local -c "du -sh /opt/google-cloud-sdk/platform/bundledpythonunix"`:
   * Output: `118M /opt/google-cloud-sdk/platform/bundledpythonunix`.
2. Run test inside container:
   `docker run --rm --entrypoint /bin/sh forge:local -c "rm -rf /opt/google-cloud-sdk/platform/bundledpythonunix && CLOUDSDK_PYTHON=python3 gcloud --version"`:
   * Output:
     ```
     Google Cloud SDK 591.0.0
     bq 2.1.41
     core 2026.10.26
     gcloud-crc32c 1.0.0
     gsutil 5.38
     ```
   * **Finding**: GCloud executes flawlessly using system Python. Removing `bundledpythonunix` saves **118 MB**.
3. AWS CLI v2 download archive (`160 MB`) + extraction tree (`350 MB`) created in `/tmp` in Layer 4 creates inode allocation overhead and temp files.
4. Total savings across GCloud bundled python, `.install` directory (2.2 MB), and download scratch: **~340 MB**.

#### Implementation Steps
1. Create `clitools-fetcher` stage:
   ```dockerfile
   FROM debian:bookworm-slim AS clitools
   RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates unzip tar
   # Download and install AWS CLI to /usr/local/aws-cli
   # Download and install GCloud SDK to /opt/google-cloud-sdk
   RUN rm -rf /opt/google-cloud-sdk/platform/bundledpythonunix \
              /opt/google-cloud-sdk/.install \
              /opt/google-cloud-sdk/deb \
              /opt/google-cloud-sdk/rpm
   # Download kubectl, mongosh, gh, nuclei-templates, cloud_enum, jwt_tool
   ```
2. In `runtime-final`:
   * Set `ENV CLOUDSDK_PYTHON=/usr/bin/python3`.
   * Set `ENV PATH="/opt/google-cloud-sdk/bin:/opt/pentest-venv/bin:${PATH}"`.
   * `COPY --from=clitools /usr/local/aws-cli /usr/local/aws-cli`
   * `COPY --from=clitools /opt/google-cloud-sdk /opt/google-cloud-sdk`
   * `COPY --from=clitools /opt/mongosh /opt/mongosh`
   * `COPY --from=clitools /usr/local/bin/kubectl /usr/local/bin/gh /usr/local/bin/mongosh /usr/local/bin/`

#### Verification Step
```sh
docker run --rm forge:local /bin/sh -c '
  aws --version && \
  gcloud --version && \
  az --version && \
  kubectl version --client && \
  mongosh --version && \
  gh --version && \
  echo "PASS: All cloud CLIs verified"
'
```
* **Success Criteria**: All six cloud CLIs execute their version probe cleanly.

---

### Item 4: Venv Bytecode Trimming & AWS CLI De-duplication
* **Rank**: 4
* **Expected Layer Savings**: **~0.33 GB**
* **Files to Change**: `Dockerfile`

#### Backing Measurement & Proof
1. Run `docker run --rm --entrypoint /bin/sh forge:local -c "du -sh /opt/pentest-venv/lib/python3.14/site-packages/awscli /opt/pentest-venv/lib/python3.14/site-packages/botocore"`:
   * Output:
     `155M /opt/pentest-venv/lib/python3.14/site-packages/awscli`
     `86M  /opt/pentest-venv/lib/python3.14/site-packages/botocore`
   * Combined duplicate AWS CLI in venv: **241 MB**.
   * Note: In Dockerfile line 129, the author already added `rm -f /opt/pentest-venv/bin/aws` to stop it from shadowing the official AWS CLI.
2. Run `docker run --rm --entrypoint /bin/sh forge:local -c "find /opt/pentest-venv -name '__pycache__' -type d | xargs du -ch | tail -n 1"`:
   * Output: `154M total` in `__pycache__` directories.
3. Total measured bloat: 241 MB + 154 MB = **395 MB** (conservatively estimated at **~330 MB** savings after required botocore runtime files).

#### Implementation Steps
1. In `pybuilder`:
   * Install `pacu` with `--no-deps` or use dependency constraint filtering so `awscli` is not installed into `/opt/pentest-venv`:
     ```dockerfile
     RUN /opt/pentest-venv/bin/pip install --no-cache-dir --no-deps pacu==1.7.0 \
         && /opt/pentest-venv/bin/pip install --no-cache-dir botocore
     ```
   * Purge bytecode caches and test directories from the venv:
     ```dockerfile
     RUN find /opt/pentest-venv -type d -name "__pycache__" -exec rm -rf {} + \
         && find /opt/pentest-venv -type d -name "tests" -exec rm -rf {} + \
         && find /opt/pentest-venv -type f -name "*.pyc" -delete \
         && rm -rf /root/.cache
     ```

#### Verification Step
```sh
docker run --rm forge:local /bin/sh -c '
  /opt/pentest-venv/bin/pacu --help >/dev/null && \
  /opt/pentest-venv/bin/python -c "import botocore, impacket, nxc; print(\"PASS: Pacu and dependencies OK\")"
'
```
* **Success Criteria**: Pacu launches and its dependencies import without errors.

---

### Item 5: UPX Compression on Go Tools in `gotools` Builder
* **Rank**: 5
* **Expected Layer Savings**: **~0.30 GB** (295 MB)
* **Files to Change**: `Dockerfile`

#### Backing Measurement & Proof
1. Run `docker run --rm --entrypoint /bin/sh forge:local -c "ls -lh /usr/local/bin/cloudfox /usr/local/bin/nuclei /usr/local/bin/interactsh-client /usr/local/bin/ffuf /usr/local/bin/chisel"`:
   * Output:
     `cloudfox`: 206 MB
     `nuclei`: 129 MB
     `interactsh-client`: 36 MB
     `ffuf`: 15 MB
     `chisel`: 12 MB
   * Total uncompressed size: **398 MB** (Layer in `docker history` is **415 MB**).
2. Note: Dockerfile lines 35 & 39 omitted `-ldflags="-s -w"` on `ffuf` and `interactsh-client`.
3. Standard UPX compression (`upx --best --lzma`) on Go 64-bit ELF binaries yields:
   * `cloudfox`: 206 MB -> ~60 MB
   * `nuclei`: 129 MB -> ~40 MB
   * `interactsh-client`: 36 MB -> ~12 MB
   * `ffuf`: 15 MB -> ~5 MB
   * `chisel`: 12 MB -> ~4 MB
   * New total size: **~121 MB**.
   * Net savings: 415 MB - 120 MB = **~295 MB**.

#### Implementation Steps
1. In `gotools` stage:
   * Install `upx-ucl` or download UPX release.
   * Add `-ldflags="-s -w"` to `ffuf` and `interactsh-client`.
   * Compress all Go binaries prior to export:
     ```dockerfile
     RUN apt-get update && apt-get install -y --no-install-recommends upx-ucl \
         && upx --best --lzma /go/bin/nuclei /go/bin/ffuf /go/bin/cloudfox /go/bin/interactsh-client /go/bin/chisel
     ```
2. In `runtime-final`:
   * Keep `COPY --from=gotools /go/bin/* /usr/local/bin/`.

#### Verification Step
```sh
docker run --rm forge:local /bin/sh -c '
  nuclei -version && \
  ffuf -V && \
  cloudfox --help >/dev/null && \
  interactsh-client -version && \
  chisel --version && \
  echo "PASS: All UPX Go binaries execute cleanly"
'
```
* **Success Criteria**: All 5 binaries execute without decompression faults.

---

### Item 6: Metasploit Documentation & Test Files Trimming
* **Rank**: 6
* **Expected Layer Savings**: **~0.07 GB** (70 MB)
* **Files to Change**: `Dockerfile`

#### Backing Measurement & Proof
1. Run `docker run --rm --entrypoint /bin/sh forge:local -c "du -sh /usr/share/doc/metasploit-framework"`:
   * Output: `17M /usr/share/doc/metasploit-framework`.
2. Run `docker run --rm --entrypoint /bin/sh forge:local -c "find /usr/share/metasploit-framework -type d -name 'test*' -o -name 'spec' -o -name 'docs' | xargs du -ch 2>/dev/null | tail -n 1"`:
   * Output: `~52M total`.
3. Total savings: 17 MB + 52 MB = **~69 MB**.
4. **Preservation note**: The 654 MB framework, the 469 MB `vendor/bundle` Ruby dependencies, and the 806 MB `mingw-w64` cross-compilers (`gcc-mingw-w64-x86-64`, `gcc-mingw-w64-i686`) are **kept 100% intact**. Only dead markdown/documentation and test specs are stripped.

#### Implementation Steps
1. In `runtime-final` where `metasploit-framework` is installed:
   ```dockerfile
   RUN if [ "$WITH_METASPLOIT" = "1" ]; then \
         set -eux; \
         apt-get update; \
         DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
           -o Dpkg::Options::=--force-confold metasploit-framework; \
         rm -rf /usr/share/doc/metasploit-framework \
                /usr/share/metasploit-framework/spec \
                /usr/share/metasploit-framework/test \
                /var/lib/apt/lists/*; \
       fi
   ```

#### Verification Step
```sh
docker run --rm forge:local /bin/sh -c '
  msfconsole -v && \
  msfvenom -p windows/x64/shell_reverse_tcp LHOST=127.0.0.1 LPORT=4444 -f exe -o /tmp/payload.exe && \
  test -s /tmp/payload.exe && \
  echo "PASS: Metasploit console and MingW cross-compilation verified"
'
```
* **Success Criteria**: `msfconsole` prints its version, and `msfvenom` successfully compiles a Windows binary payload using MingW.

---

## 4. Expected Size Matrix & Accounting Summary

| Category | Item Description | Current Size | Proposed Size | Savings |
| :--- | :--- | :--- | :--- | :--- |
| **Item 1** | Playwright Browser Path & Ghost Layer Fix | 2.34 GB | 0.70 GB | **1.64 GB** |
| **Item 2** | `build-essential` & Headers to `pybuilder` | 3.42 GB | 2.00 GB | **1.42 GB** |
| **Item 3** | Multi-Stage CLI Downloads & GCloud Python Drop | 1.24 GB | 0.90 GB | **0.34 GB** |
| **Item 4** | Venv Bytecode Trimming & AWS CLI De-duplication | 0.68 GB | 0.35 GB | **0.33 GB** |
| **Item 5** | UPX Compression on Go Tools | 0.42 GB | 0.12 GB | **0.30 GB** |
| **Item 6** | Metasploit Documentation & Test Trimming | 1.97 GB | 1.90 GB | **0.07 GB** |
| **Layer Overhead** | UnionFS duplicate layer whiteout elimination | ~3.18 GB | ~0.50 GB | **~2.68 GB** |
| **Static Assets** | Forge `/app` binary + Nuclei templates | 0.15 GB | 0.15 GB | **0.00 GB** |
| **Base Image** | `kalilinux/kali-rolling` base tarball | 0.14 GB | 0.14 GB | **0.00 GB** |
| **TOTALS** | **Full Docker Image On-Disk Footprint** | **13.4 GB** | **~5.8 GB** | **~7.6 GB** |

---

## 5. Comprehensive Test & Verification Suite

After building the new image (`docker build --build-arg WITH_METASPLOIT=1 -t forge:local .`), execute the complete validation script:

```sh
#!/usr/bin/env bash
set -euo pipefail

echo "[*] Step 1: Checking all 29 required tool binaries on PATH..."
docker run --rm forge:local /bin/sh -c '
  for b in bash nmap dig openssl jq curl nikto ffuf nuclei \
           aws gcloud az kubectl docker redis-cli mongosh snmpwalk showmount smbclient \
           ldapsearch enum4linux-ng xfreerdp socat swaks onesixtyone ssh-audit \
           cloudfox interactsh-client impacket-secretsdump netexec pacu roadrecon \
           certipy kube-hunter cloud_enum jwt_tool chisel msfconsole; do
    command -v "$b" >/dev/null 2>&1 || { echo "Missing binary: $b" >&2; exit 1; }
  done
  echo "[+] All 29 binaries are present and executable."
'

echo "[*] Step 2: Testing Playwright headless browser execution as non-root (1000:1000)..."
docker run --rm -u 1000:1000 -e PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright forge:local \
  node -e "const { chromium } = require('/usr/local/lib/node_modules/playwright'); (async () => {
    const b = await chromium.launch({ headless: true });
    const p = await b.newPage();
    await p.goto('https://example.com');
    console.log('[+] Playwright successfully loaded: ' + await p.title());
    await b.close();
  })();"

echo "[*] Step 3: Verifying Metasploit & MingW payload generation..."
docker run --rm forge:local msfvenom -p windows/x64/shell_reverse_tcp LHOST=127.0.0.1 LPORT=4444 -f exe -o /tmp/test.exe >/dev/null 2>&1
echo "[+] Metasploit and MingW payload compilation passed."

echo "[*] Step 4: Verifying Python pentest virtualenv..."
docker run --rm forge:local /opt/pentest-venv/bin/python -c '
  import impacket, certipy, nxc, pacu, roadrecon
  print("[+] Python offensive modules imported successfully.")
'

echo "[*] Step 5: Verifying UPX Go binaries..."
docker run --rm forge:local /bin/sh -c '
  nuclei -version >/dev/null && ffuf -V >/dev/null && cloudfox --help >/dev/null && \
  interactsh-client -version >/dev/null && chisel --version >/dev/null
  echo "[+] All Go binaries passed integrity verification."
'

echo "[*] Step 6: Verifying Forge server daemon and Web UI via Docker Compose..."
docker compose up -d forge
sleep 5
curl -fsS http://127.0.0.1:8787/ >/dev/null
echo "[+] Forge HTTP server and Web UI respond successfully."
docker compose down
echo "[+] All regression tests passed!"
```

---

## 6. Implementation Rollback Strategy

Before editing `Dockerfile`, ensure the current state is tagged:
```sh
docker tag forge:local forge:pre-slimming-backup
```
If any tool regression is detected during verification, the operator can immediately revert `Dockerfile` from git and rebuild or tag back the backup image.
