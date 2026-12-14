#!/usr/bin/env python3
"""
Kali Security MCP Server - Wraps common Kali Linux security tools as MCP tools for authorized testing.
"""
import os
import re
import sys
import shutil
import logging
import ipaddress
import subprocess
from urllib.parse import urlparse

from mcp.server.fastmcp import FastMCP

# Configure logging to stderr (stdout carries the MCP stdio transport).
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    stream=sys.stderr
)
logger = logging.getLogger("kali-server")

# Initialize MCP server - NO PROMPT PARAMETER!
mcp = FastMCP("kali-security")

# === CONFIGURATION (environment variables) ===
# How long any single tool invocation may run before it is killed.
CMD_TIMEOUT = int(os.environ.get("KALI_CMD_TIMEOUT", "300"))
# Hard cap on characters returned to the client, so huge scans don't flood the model.
MAX_OUTPUT_CHARS = int(os.environ.get("KALI_MAX_OUTPUT_CHARS", "10000"))
# Comma-separated scope allowlist. When set, every target host must match one entry
# (exact host, parent domain, or a CIDR the target IP falls inside). Empty = no restriction.
ALLOWED_TARGETS = [t.strip().lower() for t in os.environ.get("KALI_ALLOWED_TARGETS", "").split(",") if t.strip()]
# Optional WPScan API token for vulnerability data (enables version/vuln lookups).
WPSCAN_API_TOKEN = os.environ.get("WPSCAN_API_TOKEN", "")
# Default wordlist for dirb. Must live under an allowed wordlist directory (see WORDLIST_DIRS).
DEFAULT_WORDLIST = os.environ.get("KALI_DIRB_WORDLIST", "/usr/share/dirb/wordlists/common.txt")

WORDLIST_DIRS = ("/usr/share/dirb/wordlists", "/usr/share/wordlists", "/usr/share/seclists")

# === VALIDATION HELPERS ===
# A conservative hostname/IP/CIDR/range charset. Deliberately excludes shell metacharacters,
# whitespace, and anything that could be read as a flag.
_TARGET_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:/-]{0,252}$')
_PORTS_RE = re.compile(r'^[0-9,\-]{1,64}$')
_TERM_RE = re.compile(r'^[A-Za-z0-9 ._+-]{1,120}$')


class ValidationError(Exception):
    """Raised when user input fails validation."""


def _host_in_scope(host):
    """Return True if host is allowed by the ALLOWED_TARGETS scope (or scope is unset)."""
    if not ALLOWED_TARGETS:
        return True
    host = host.lower().strip(".")
    for entry in ALLOWED_TARGETS:
        # CIDR entry: match if the target is an IP inside the network.
        if "/" in entry:
            try:
                if ipaddress.ip_address(host) in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                pass
            continue
        # Exact host or subdomain of an allowed domain.
        if host == entry or host.endswith("." + entry):
            return True
    return False


def validate_target(target):
    """Validate a bare host/IP/CIDR target for scanners like nmap and nikto."""
    target = (target or "").strip()
    if not target:
        raise ValidationError("target is required")
    if target.startswith("-"):
        raise ValidationError("target may not start with '-' (argument injection)")
    if not _TARGET_RE.match(target):
        raise ValidationError(f"target '{target}' contains invalid characters")
    # Scope check uses the host portion, dropping any CIDR/range suffix.
    host = target.split("/")[0].split("-")[0]
    if not _host_in_scope(host):
        raise ValidationError(f"target '{host}' is outside the authorized scope (KALI_ALLOWED_TARGETS)")
    return target


def validate_url(url):
    """Validate an http(s) URL and confirm its host is in scope."""
    url = (url or "").strip()
    if not url:
        raise ValidationError("url is required")
    if url.startswith("-"):
        raise ValidationError("url may not start with '-' (argument injection)")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValidationError("url must start with http:// or https://")
    if not parsed.hostname:
        raise ValidationError("url has no host")
    if not _TARGET_RE.match(parsed.hostname):
        raise ValidationError(f"url host '{parsed.hostname}' contains invalid characters")
    if not _host_in_scope(parsed.hostname):
        raise ValidationError(f"host '{parsed.hostname}' is outside the authorized scope (KALI_ALLOWED_TARGETS)")
    return url


def validate_ports(ports):
    """Validate an nmap-style port spec like 22,80,443 or 1-1024. Empty is allowed."""
    ports = (ports or "").strip()
    if not ports:
        return ""
    if not _PORTS_RE.match(ports):
        raise ValidationError("ports must contain only digits, commas and hyphens")
    return ports


def validate_term(term):
    """Validate a free-text search term (searchsploit)."""
    term = (term or "").strip()
    if not term:
        raise ValidationError("search term is required")
    if not _TERM_RE.match(term):
        raise ValidationError("search term contains invalid characters")
    return term


def validate_wordlist(path):
    """Validate a dirb wordlist path: must resolve inside an allowed wordlist directory."""
    path = (path or "").strip() or DEFAULT_WORDLIST
    real = os.path.realpath(path)
    if not any(real == os.path.realpath(d) or real.startswith(os.path.realpath(d) + os.sep) for d in WORDLIST_DIRS):
        raise ValidationError(f"wordlist must live under one of {', '.join(WORDLIST_DIRS)}")
    if not os.path.isfile(real):
        raise ValidationError(f"wordlist '{real}' not found")
    return real


# === COMMAND RUNNER ===
def run_tool(args):
    """Run a tool as a list of args with no shell, capturing and truncating its output."""
    exe = shutil.which(args[0])
    if not exe:
        return f"❌ Error: '{args[0]}' is not installed in this image"
    logger.info("Running: %s", " ".join(args))
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=CMD_TIMEOUT,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return f"⏱️ Error: '{args[0]}' timed out after {CMD_TIMEOUT}s (raise KALI_CMD_TIMEOUT if needed)"
    except Exception as e:
        logger.error("Execution error: %s", e)
        return f"❌ Error: {str(e)}"

    output = (proc.stdout or "") + (("\n" + proc.stderr) if proc.stderr else "")
    output = output.strip()
    if not output:
        output = f"(no output; exit code {proc.returncode})"
    truncated = False
    if len(output) > MAX_OUTPUT_CHARS:
        output = output[:MAX_OUTPUT_CHARS]
        truncated = True

    header = f"$ {' '.join(args)}\n(exit code: {proc.returncode})\n"
    body = f"```\n{output}\n```"
    if truncated:
        body += f"\n\n…output truncated to {MAX_OUTPUT_CHARS} chars (raise KALI_MAX_OUTPUT_CHARS for more)."
    return header + body


# === MCP TOOLS ===

@mcp.tool()
def run_nmap(target: str = "", ports: str = "", scan_type: str = "connect") -> str:
    """Scan a host or network with nmap; scan_type is connect, syn, version, quick, or ping."""
    try:
        target = validate_target(target)
        ports = validate_ports(ports)
        scan_flags = {
            "connect": ["-sT"],
            "syn": ["-sS"],
            "version": ["-sV"],
            "quick": ["-F"],
            "ping": ["-sn"],
        }
        flags = scan_flags.get(scan_type.strip().lower())
        if flags is None:
            return "❌ Error: scan_type must be one of connect, syn, version, quick, ping"
        args = ["nmap"] + flags
        if ports and scan_type != "ping":
            args += ["-p", ports]
        args += ["--", target]
        return run_tool(args)
    except ValidationError as e:
        return f"❌ Error: {e}"


@mcp.tool()
def run_nikto(target: str = "") -> str:
    """Scan a web host for known vulnerabilities and misconfigurations with nikto."""
    try:
        target = validate_target(target)
        return run_tool(["nikto", "-maxtime", str(CMD_TIMEOUT), "-ask", "no", "-host", target])
    except ValidationError as e:
        return f"❌ Error: {e}"


@mcp.tool()
def run_sqlmap(url: str = "", level: str = "1", risk: str = "1") -> str:
    """Test a URL for SQL injection with sqlmap in non-interactive batch mode."""
    try:
        url = validate_url(url)
        lvl = level.strip() or "1"
        rsk = risk.strip() or "1"
        if lvl not in ("1", "2", "3", "4", "5"):
            return "❌ Error: level must be 1-5"
        if rsk not in ("1", "2", "3"):
            return "❌ Error: risk must be 1-3"
        return run_tool(["sqlmap", "-u", url, "--batch", "--level", lvl, "--risk", rsk])
    except ValidationError as e:
        return f"❌ Error: {e}"


@mcp.tool()
def run_wpscan(url: str = "", enumerate: str = "vp") -> str:
    """Scan a WordPress site with wpscan; enumerate is a wpscan option string like vp, u, or ap."""
    try:
        url = validate_url(url)
        enum = enumerate.strip()
        if enum and not re.match(r'^[a-z]{1,4}$', enum):
            return "❌ Error: enumerate must be a short letter code like vp, u, or ap"
        args = ["wpscan", "--url", url, "--no-banner", "--format", "cli-no-color"]
        if enum:
            args += ["--enumerate", enum]
        if WPSCAN_API_TOKEN:
            args += ["--api-token", WPSCAN_API_TOKEN]
        return run_tool(args)
    except ValidationError as e:
        return f"❌ Error: {e}"


@mcp.tool()
def run_dirb(url: str = "", wordlist: str = "") -> str:
    """Brute-force web directories and files with dirb using a server-side wordlist."""
    try:
        url = validate_url(url)
        wl = validate_wordlist(wordlist)
        return run_tool(["dirb", url, wl, "-S"])
    except ValidationError as e:
        return f"❌ Error: {e}"


@mcp.tool()
def run_zap_baseline(url: str = "") -> str:
    """Run an OWASP ZAP passive baseline scan against a target URL and report alerts."""
    try:
        url = validate_url(url)
        for candidate in ("zap-baseline.py", "zaproxy"):
            if shutil.which(candidate):
                if candidate == "zap-baseline.py":
                    return run_tool(["zap-baseline.py", "-t", url, "-I"])
                break
        return run_tool(["zap-baseline.py", "-t", url, "-I"])
    except ValidationError as e:
        return f"❌ Error: {e}"


@mcp.tool()
def run_searchsploit(term: str = "") -> str:
    """Search the local Exploit-DB database (searchsploit) for public exploits by keyword."""
    try:
        term = validate_term(term)
        args = ["searchsploit", "--color"]
        # Each whitespace-separated word becomes its own validated argument.
        for word in term.split():
            if word.startswith("-"):
                return "❌ Error: search words may not start with '-'"
            args.append(word)
        return run_tool(args)
    except ValidationError as e:
        return f"❌ Error: {e}"


# === SERVER STARTUP ===
if __name__ == "__main__":
    logger.info("Starting Kali Security MCP server...")
    if ALLOWED_TARGETS:
        logger.info("Scope restricted to: %s", ", ".join(ALLOWED_TARGETS))
    else:
        logger.warning("KALI_ALLOWED_TARGETS is empty: no scope restriction is enforced.")
    try:
        mcp.run(transport='stdio')
    except Exception as e:
        logger.error("Server error: %s", e, exc_info=True)
        sys.exit(1)
