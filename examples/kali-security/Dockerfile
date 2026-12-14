# Kali Security MCP Server
# Base on Kali rolling so the standard security tooling is available from apt.
FROM kalilinux/kali-rolling

WORKDIR /app

# --- Configuration defaults (override at runtime, see README) ---
ENV PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive \
    PATH="/opt/venv/bin:$PATH" \
    KALI_CMD_TIMEOUT=300 \
    KALI_MAX_OUTPUT_CHARS=10000 \
    KALI_ALLOWED_TARGETS="" \
    KALI_DIRB_WORDLIST=/usr/share/dirb/wordlists/common.txt

# Install the security tools plus a Python venv.
#   nmap nikto sqlmap wpscan dirb  -> scanners requested
#   exploitdb                      -> provides searchsploit + local Exploit-DB
#   zaproxy                        -> OWASP ZAP (zap-baseline.py)
#   wordlists                      -> extra wordlists for dirb
#   libcap2-bin                    -> setcap, so non-root nmap can use raw sockets
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap \
        nikto \
        sqlmap \
        wpscan \
        dirb \
        exploitdb \
        zaproxy \
        wordlists \
        libcap2-bin \
        ca-certificates \
        python3 \
        python3-venv \
    && rm -rf /var/lib/apt/lists/*

# Isolate Python deps in a venv (Kali's system Python is externally managed).
RUN python3 -m venv /opt/venv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Grant nmap the capabilities it needs for raw-socket (SYN) scans. These only
# take effect if the container is actually given NET_RAW/NET_ADMIN at runtime;
# otherwise the "connect" scan type still works unprivileged.
RUN setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip "$(command -v nmap)" || true

# Copy the server code.
COPY kali_server.py .

# Create and switch to a non-root user.
RUN useradd -m -u 1000 mcpuser && chown -R mcpuser:mcpuser /app
USER mcpuser

# Run the server over stdio.
CMD ["python", "kali_server.py"]
