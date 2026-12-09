# Qualys MCP Server — Triage edition

> ⚠️ **Unofficial project.** Not affiliated with, endorsed by, or supported by Qualys, Inc.

This repository is a fork of **[nelssec/qualys-mcp](https://github.com/nelssec/qualys-mcp)** by Andrew Nelson (MIT). It keeps all the upstream tools and adds what an **automated SOC alert-triage pipeline** needs (for example an n8n workflow that reads security bulletins and assesses CVE impact):

- **`cve_impact`** — machine-readable impact for a list of CVEs: QID mapping, KB details and the **complete** list of hosts with open VMDR detections (no sampling).
- **`software_exposure`** — assets running a product, from the CSAM software inventory, **without needing a QID**: flags potentially exposed assets as soon as a CVE is published, before Qualys releases a detection or hosts are rescanned.
- VMDR host detection moved to API v4.0; CVE → host lookup no longer requires CSAM.

Everything below the [triage tools](#triage-tools-this-fork) section is the upstream documentation, updated where the fork differs.

**📖 [Upstream documentation →](https://qualys-mcp.netlify.app/)**

## Triage tools (this fork)

### `cve_impact(cves, max_hosts=0)`

| Parameter | Description |
|-----------|-------------|
| `cves` | List of CVE IDs. Invalid and duplicate entries are dropped. |
| `max_hosts` | Max confirmed hosts per CVE. `0` (default) = all hosts. |

Returns, per CVE, `status` (`ok`, `no_qid_mapping` or `error`), the QIDs with KB details (severity, CVSS, QDS, threat intel, ransomware, patch, solution) and `confirmedHosts` (`hostCount`, `hosts`, `lookupOk`). A `summary` gives the unique affected hosts across all CVEs and the CVEs whose lookup failed.

Confirmed hosts come from VMDR detections (New / Active / Re-Opened), so they exist only once Qualys has released a QID **and** the host has been assessed since (scan or Cloud Agent). `no_qid_mapping` means it is too early for detections: use `software_exposure`.

### `software_exposure(products, include_os=True, max_assets=0)`

| Parameter | Description |
|-----------|-------------|
| `products` | List of `{"name", "aliases", "vendor", "label"}` objects or plain strings, e.g. `{"name": "TeamViewer", "vendor": "TeamViewer"}`. |
| `include_os` | Also match the operating-system name (default `true`). Appliances such as *VMware vCenter Server Appliance* appear only there. |
| `max_assets` | Max assets returned per product. `0` (default) = all. Counts are always complete. |

For each product it searches CSAM `software.name CONTAINS <term>` (and `operatingSystem.name`, if enabled) for the name and every alias, follows cursor pagination to the end and de-duplicates by asset. It returns:

- per product: `assetCount`, `softwareMatchCount`, `osMatchCount`, `complete` (false if a page failed or the page cap was hit), `errors`;
- per asset: hostname, IP, OS, last seen and only the **matching** software entries, each with `version`, `build` (full version from CSAM `update`), `publisher` and `discoverySources`.

**Versions are not compared by the server**: the caller holds the vulnerable ranges (CVE.org / NVD) and should compare the full `build`, check the platform (a Linux-only CVE does not hit Windows assets) and treat the result as *potential* exposure until VMDR confirms it.

Tips:

- Use specific product names. A bare vendor name ("VMware") matches every product of that vendor; a generic term ("vCenter") also matches "vCenter Converter".
- Entries found only by the IP Scanner have less reliable versions than Cloud Agent ones.
- Linux distributions backport fixes without changing the upstream version, so package versions can look vulnerable after patching.
- Requires the CSAM module. `SOFTWARE_EXPOSURE_MAX_PAGES` (default 200 pages × 100 assets) caps each search; `CSAM_SOFTWARE_FIELD` / `CSAM_OS_FIELD` override the filter fields.

### `qualys-inventory` — local software-inventory index (separate service)

A live CSAM search for a widespread product (e.g. *.NET Framework*, installed on most Windows hosts) pulls tens of thousands of software lists and can exhaust the CSAM rate limit (300 calls/hour per API user). `qualys-inventory` keeps a **local SQLite copy** of the CSAM software inventory and answers the same question in milliseconds, with no Qualys call at alert time.

It ships in the same image, with its own entrypoint, and runs as a second container:

- **Initial load**: every asset with its software list (≈ 360 calls for 36,000 assets, about 4 hours at the default budget). Resumable: the cursor is saved, so a restart continues where it stopped.
- **Incremental update** every `INVENTORY_SYNC_HOURS` (default 4): only assets whose software changed (`software.lastUpdated GREATER <last run − 1 h>`).
- **Full re-sync** every `INVENTORY_FULL_RESYNC_DAYS` (default 7) to drop deleted assets.
- **Self-throttling**: at most `INVENTORY_MAX_CALLS_PER_HOUR` calls (default 100), and it pauses while Qualys reports `X-RateLimit-Remaining <= INVENTORY_RESERVE_CALLS` (default 100), so calls stay available for qualys-mcp, which uses the same API user. On HTTP 429 it waits for the window to reset.

HTTP API (internal network only; `Authorization: Bearer <INVENTORY_AUTH_TOKEN or MCP_AUTH_TOKEN>`):

| Endpoint | Description |
|----------|-------------|
| `GET /status` | Index size, `indexComplete`, `inventoryAsOf`, initial-load progress, last error, sync state, calls used in the last hour, why the worker is waiting. |
| `POST /exposure` | Body `{"products": [...], "include_os": true, "max_assets": 0}`. Same input and output as `software_exposure`, plus `source: "index"`, `indexComplete` and `inventoryAsOf`. While the initial load is running `indexComplete` is false and every product is marked incomplete. |
| `POST /sync` | Start an incremental update now. |

Compose (same image as qualys-mcp):

```yaml
  qualys-inventory:
    image: qualys-mcp:latest
    entrypoint: ["/app/venv/bin/qualys-inventory"]
    env_file: [./qualys.env]          # same QUALYS_* credentials and MCP_AUTH_TOKEN
    environment:
      INVENTORY_SYNC_HOURS: "4"
      INVENTORY_MAX_CALLS_PER_HOUR: "100"
      INVENTORY_RESERVE_CALLS: "100"
    volumes:
      - qualys_inventory:/data/inventory
    read_only: true
    tmpfs: [/tmp]
    restart: unless-stopped
```

Other settings: `INVENTORY_DB` (default `/data/inventory/inventory.sqlite`), `INVENTORY_PORT` (default `MCP_PORT`, 8000), `INVENTORY_FULL_RESYNC_DAYS` (`0` = never), `INVENTORY_INCREMENTAL_FIELD` (default `software.lastUpdated`).

### Install this fork

`uvx qualys-mcp` and `pip install qualys-mcp` install the **upstream** package from PyPI, which does not include these tools. Install from this repository instead:

```bash
uvx --from git+https://github.com/AxelSecurity/qualys-mcp-triage qualys-mcp
```

or build the Docker image from a clone (see [Run with Docker](#run-with-docker-streamable-http)).

## What's new in v0.2.9

- Streamable HTTP + Docker support — run the server as a persistent, network-reachable container instead of stdio-only (see [Run with Docker](#run-with-docker-streamable-http) below).
- Fixed per-asset detections in issue #229.
- **Breaking:** now requires Python ≥3.10 and `fastmcp` ≥2.11 — Python 3.9 installs are no longer supported.

## Setup

Add to `~/Library/Application Support/Claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "qualys": {
      "command": "uvx",
      "args": ["qualys-mcp"],
      "env": {
        "QUALYS_USERNAME": "your-username",
        "QUALYS_PASSWORD": "your-password",
        "QUALYS_POD": "US2"
      }
    }
  }
}
```

Set `QUALYS_POD` to your platform POD — the server derives the correct API and gateway URLs automatically.

**Supported pods:** `US1` `US2` `US3` `US4` `EU1` `EU2` `EU3` `IN1` `CA1` `AE1` `UK1` `AU1` `KSA1`

> **Advanced:** If you need to override the auto-derived URLs, set `QUALYS_BASE_URL` and `QUALYS_GATEWAY_URL` explicitly instead of `QUALYS_POD`. Explicit URLs take priority.

Requires [uv](https://docs.astral.sh/uv/): `brew install uv` or `curl -LsSf https://astral.sh/uv/install.sh | sh`

### Updating

`uvx` caches the resolved build, so a plain `uvx qualys-mcp` keeps running the
version it first downloaded — it does **not** auto-upgrade when a new release
ships. To move to the latest version, clear the cache and restart Claude Desktop:

```bash
uv cache clean qualys-mcp
```

To pin (and control) the version explicitly, set it in your config args:

```json
"args": ["qualys-mcp@0.2.7"]
```

`pip install -U qualys-mcp` only updates a pip-installed copy — it has no effect
on the `uvx`-launched server.

### Alternative

```bash
pip install qualys-mcp
qualys-mcp
```

### Self-Signed Certificates

For environments with self-signed certs, add `"QUALYS_SSL_VERIFY": "false"` to the env block.

## Run with Docker (Streamable HTTP)

Prefer a persistent, network-reachable server over the `uvx` stdio setup above? Run it as a container instead:

```bash
docker build -t qualys-mcp:latest .
cp .env.example .env
$EDITOR .env                      # set your Qualys credentials
docker compose up -d
claude mcp add --transport http qualys http://127.0.0.1:8000/mcp/
```

See **[docs/DOCKER.md](docs/DOCKER.md)** for the full guide: environment variables, connecting other MCP clients, security notes, and troubleshooting.

## Tools

7 workflow tools that intelligently dispatch to 42 internal aggregators across all Qualys modules, plus three single-purpose tools (the last two added by this fork). Each tool handles routing, concurrent API calls, cross-domain correlation, and response synthesis automatically.

| Tool | What it answers |
|------|----------------|
| `investigate` | Deep-dive any security topic — CVEs, threat actors, assets, EDR/FIM events, KB searches |
| `assess_risk` | Cross-domain risk — VMs, cloud (AWS/Azure/GCP/OCI), containers, web apps, certificates, assets |
| `check_compliance` | Compliance posture — PCI, HIPAA, CIS, NIST, SOC2 pass/fail, failing controls, exceptions |
| `plan_remediation` | Patch priorities, deployment status, mitigation coverage, program gap analysis |
| `security_overview` | Daily/weekly/monthly briefing — scanner health, scan status, vulnerability findings |
| `reports` | Generate, list, download, and manage Qualys reports |
| `cache_status` | View and clear API caches |
| `aws_org_connectors` | AWS Organization connectors: sync state, attached accounts, capabilities |
| `cve_impact` | Structured impact for a list of CVEs: QIDs, KB details, complete list of hosts with VMDR detections |
| `software_exposure` | Assets running a product from the CSAM software inventory, without a QID |

### Key Parameters

**investigate**
- `target` — CVE ID, threat actor, hostname, IP, or free-text topic
- `depth` — `quick` (~10s) / `standard` (~20s) / `deep` (~45s)
- `scope` — `all` / `vulns` / `threats` / `assets` / `edr` / `fim`

**assess_risk**
- `scope` — `all` / `cloud` / `containers` / `web` / `certs` / `assets`
- `tag` / `asset_group` — filter by business group
- `provider` — `aws` / `azure` / `gcp` (cloud scope)
- `asset_id` — single asset deep-dive

**check_compliance**
- `framework` — `PCI` / `HIPAA` / `CIS` / `NIST` / `SOC2`
- `include_exceptions` — include risk acceptances

**plan_remediation**
- `scope` — `all` / `patches` / `mitigations` / `program`
- `severity` — `critical` / `high` / `moderate`
- `cves` / `qids` — check mitigation coverage for specific vulns

**security_overview**
- `period` — `today` / `week` / `month`
- `quick` — fast snapshot (~2s) vs full briefing

## Example Conversations

### Daily Operations
```
"Give me a security overview"                  → security_overview(quick=True)
"What happened this week?"                     → security_overview(period="week")
"What should we patch first?"                  → plan_remediation(scope="patches", severity="critical")
"How's our compliance?"                        → check_compliance()
```

### Investigation
```
"Tell me about CVE-2024-3400"                  → investigate(target="CVE-2024-3400")
"Are we exposed to ransomware?"                → investigate(target="ransomware")
"What do we know about Iranian threats?"        → investigate(target="iran")
"Investigate this host: 10.0.0.1"              → investigate(target="10.0.0.1", scope="edr")
```

### Risk Assessment
```
"What's our overall risk?"                     → assess_risk(scope="all")
"How's our cloud security?"                    → assess_risk(scope="cloud")
"Any container vulnerabilities?"               → assess_risk(scope="containers")
"Web app security status?"                     → assess_risk(scope="web")
"Show me risk for Production assets"           → assess_risk(tag="Production")
```

### Compliance & Remediation
```
"Are we PCI compliant?"                        → check_compliance(framework="PCI")
"What's our patch coverage?"                   → plan_remediation(scope="patches")
"Is there a mitigation for CVE-2024-3400?"     → plan_remediation(cves=["CVE-2024-3400"])
"What security gaps do we have?"               → plan_remediation(scope="program")
```

### Multi-Step Workflows
```
"New critical CVE dropped — what do I need to know?"
→ investigate(target="CVE-...") → plan_remediation(cves=["CVE-..."]) → check_compliance()

"Prepare me for the weekly security standup"
→ security_overview(period="week") → assess_risk(scope="all") → plan_remediation(scope="patches")

"PCI audit prep"
→ check_compliance(framework="PCI", include_exceptions=True) → assess_risk(scope="all") → plan_remediation()
```

## Architecture

```
AI Assistant → qualys_mcp.py (10 tools) → workflows/ (dispatch + synthesis) → aggregators.py (42 functions) → api.py (HTTP + caching) → Qualys APIs
```

Each workflow tool:
1. Builds a dispatch plan based on parameters
2. Runs selected aggregators concurrently
3. Merges results into a unified response envelope
4. Applies cross-domain correlation
5. Returns prioritized findings and recommended actions

## Performance

Tested on an 89,000-asset environment (US2 POD):

| Workflow | Time |
|----------|------|
| `security_overview(quick=True)` | 1.7s |
| `assess_risk(scope="cloud")` | 1.3s |
| `assess_risk(scope="containers")` | 3.1s |
| `check_compliance()` | <1ms (cached) |
| `plan_remediation(scope="patches")` | 2.6s |
| `investigate(target="CVE-2024-3400")` | ~33s |
| `assess_risk(scope="all")` | 4.9s |

> **Cold start:** The first query after launching takes 2-10s longer while the bearer token is acquired and caches warm up. A background thread pre-fetches VMDR detections on startup. After the first query, responses are significantly faster. Ask `security_overview(quick=True)` first to warm caches.

## Eval Harness

300 routing test questions + 900 variants + 30 multi-turn conversation workflows for automated evaluation.

```bash
# Install eval dependencies
pip install anthropic mcp python-dotenv pyyaml

# Run eval
python -m eval --quick
```

## Testing

```bash
# Unit tests (435 tests)
pip install pytest
QUALYS_MCP_CACHE_DIR=$(mktemp -d) pytest tests/ --ignore=tests/conversations -q

# Smoke test
bash test_tools.sh fast
```

## Qualys PODs

| POD | BASE_URL | GATEWAY_URL |
|-----|----------|-------------|
| US1 | qualysapi.qualys.com | gateway.qg1.apps.qualys.com |
| US2 | qualysapi.qg2.apps.qualys.com | gateway.qg2.apps.qualys.com |
| US3 | qualysapi.qg3.apps.qualys.com | gateway.qg3.apps.qualys.com |
| US4 | qualysapi.qg4.apps.qualys.com | gateway.qg4.apps.qualys.com |
| EU1 | qualysapi.qualys.eu | gateway.qg1.apps.qualys.eu |
| EU2 | qualysapi.qg2.apps.qualys.eu | gateway.qg2.apps.qualys.eu |
| EU3 | qualysapi.qg3.apps.qualys.eu | gateway.qg3.apps.qualys.eu |
| IN1 | qualysapi.qg1.apps.qualys.in | gateway.qg1.apps.qualys.in |
| CA1 | qualysapi.qg1.apps.qualys.ca | gateway.qg1.apps.qualys.ca |
| AE1 | qualysapi.qg1.apps.qualys.ae | gateway.qg1.apps.qualys.ae |
| UK1 | qualysapi.qg1.apps.qualys.co.uk | gateway.qg1.apps.qualys.co.uk |
| AU1 | qualysapi.qg1.apps.qualys.com.au | gateway.qg1.apps.qualys.com.au |
| KSA1 | qualysapi.qg1.apps.qualysksa.com | gateway.qg1.apps.qualysksa.com |

## License

MIT - Copyright (c) 2025-2026 Andrew Nelson. See [LICENSE](LICENSE).

Fork changes (`cve_impact`, `software_exposure`, VMDR v4.0 host lookup) are released under the same license.
