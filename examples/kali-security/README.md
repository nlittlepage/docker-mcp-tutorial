# 🛡️ Kali Security MCP Server

An MCP server that exposes common Kali Linux security tools — **nmap, nikto, sqlmap, wpscan, dirb, OWASP ZAP, and searchsploit** — as MCP tools your AI client can call. Built for the Docker MCP Toolkit, it runs each tool inside a Kali container as a **non-root** user with validated inputs.

> ⚠️ **Authorized use only.** These are active scanning and exploitation tools. Only run them against systems you own or have **explicit written permission** to test. Use `KALI_ALLOWED_TARGETS` to pin the server to your engagement scope.

## Tools

| Tool | Underlying binary | What it does |
|------|-------------------|--------------|
| `run_nmap(target, ports, scan_type)` | `nmap` | Port/host scan. `scan_type`: `connect` (default, unprivileged), `syn`, `version`, `quick`, `ping`. |
| `run_nikto(target)` | `nikto` | Web server vulnerability/misconfiguration scan. |
| `run_sqlmap(url, level, risk)` | `sqlmap` | SQL injection test, non-interactive (`--batch`). `level` 1-5, `risk` 1-3. |
| `run_wpscan(url, enumerate)` | `wpscan` | WordPress scan. `enumerate` is a wpscan code like `vp`, `u`, `ap`. |
| `run_dirb(url, wordlist)` | `dirb` | Web content/directory brute force. `wordlist` must be a server-side path under an allowed wordlist dir. |
| `run_zap_baseline(url)` | `zap-baseline.py` | OWASP ZAP passive baseline scan. |
| `run_searchsploit(term)` | `searchsploit` | Keyword search of the local Exploit-DB. |

## Security design

- **No shell.** Every tool runs via `subprocess.run([...], shell=False)` with an argument list — user input is never concatenated into a shell command.
- **Input validation.** Targets, URLs, port specs, and search terms are checked against strict allowlisted character sets; anything with whitespace or shell metacharacters is rejected.
- **Argument-injection protection.** Inputs may not begin with `-`, and targets are passed after a `--` separator so they can't be read as flags.
- **Scope enforcement.** If `KALI_ALLOWED_TARGETS` is set, every target/URL host must match an allowed host, parent domain, or CIDR — otherwise the call is refused.
- **Path-traversal protection.** `dirb` wordlists must resolve inside `/usr/share/dirb/wordlists`, `/usr/share/wordlists`, or `/usr/share/seclists`.
- **Bounded output/time.** Each run is killed after `KALI_CMD_TIMEOUT` seconds, and output is truncated to `KALI_MAX_OUTPUT_CHARS`.
- **Non-root.** The container runs as user `mcpuser` (UID 1000).

## Environment variables

| Variable | Default | Purpose |
|----------|---------|---------|
| `KALI_CMD_TIMEOUT` | `300` | Max seconds per tool invocation. |
| `KALI_MAX_OUTPUT_CHARS` | `10000` | Max characters returned to the client. |
| `KALI_ALLOWED_TARGETS` | *(empty)* | Comma-separated scope allowlist (hosts, domains, CIDRs). Empty = unrestricted (a warning is logged). |
| `KALI_DIRB_WORDLIST` | `/usr/share/dirb/wordlists/common.txt` | Default dirb wordlist. |
| `WPSCAN_API_TOKEN` | *(empty)* | Optional WPScan API token to enable vulnerability data. |

## Build

```bash
cd examples/kali-security
docker build -t kali-security-mcp-server .
```

The Kali base image plus ZAP/Java make this a large build (well over 1 GB) and a few minutes to pull/install. That's expected.

## Capabilities (nmap raw sockets)

The default `connect` scan works unprivileged, so no extra capabilities are needed for most use. The image runs `setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip` on the nmap binary, so **SYN scans** (`scan_type="syn"`) work *if* the container is granted those capabilities at runtime:

```bash
docker run -i --rm --cap-add=NET_RAW --cap-add=NET_ADMIN \
  -e KALI_ALLOWED_TARGETS="scanme.nmap.org" \
  kali-security-mcp-server
```

Without the `--cap-add` flags the container still runs; SYN scans simply fall back to failing, while `connect` scans keep working.

## Register with the Docker MCP gateway

See [`install_instructions.txt`](install_instructions.txt) for the full catalog/registry/client wiring. In short: build the image, add a `kali-security` entry to `~/.docker/mcp/catalogs/custom.yaml` (listing all seven tools), reference it in `~/.docker/mcp/registry.yaml` under the `registry:` key, add the custom catalog to your Claude Desktop gateway args, then restart the client.
