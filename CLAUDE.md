# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this repo is

A tutorial repo for the NetworkChuck Docker MCP video, and it's mostly documentation. The only runnable code is one example server, `examples/dice-roller/`. There's no build system, test suite or linter. The rest is Markdown guides (`docs/`, `quick-start/`, `resources/`) plus `mcp-builder-prompt/mcp-builder-prompt.md`, a prompt that tells an LLM how to generate a complete Dockerized MCP server.

## Commands

```bash
# Build the example server image
cd examples/dice-roller && docker build -t dice-mcp-server .

# Smoke-test the server over stdio (it waits for MCP JSON-RPC on stdin)
docker run -i --rm dice-mcp-server

# Run locally without Docker
pip install -r examples/dice-roller/requirements.txt   # mcp[cli]>=1.2.0
python examples/dice-roller/dice_server.py

# Docker MCP Toolkit CLI (needs Docker Desktop with the MCP Toolkit beta feature)
docker mcp server list
docker mcp secret set NAME="value" && docker mcp secret list
docker mcp gateway run --transport sse      # network access on :8811
```

## How a server gets wired into a client

Servers don't run on their own. The Docker MCP Gateway starts them as containers when a client needs them. Registering a new server touches several files outside this repo:

1. **Docker image**: built from the server's Dockerfile (`python:3.11-slim`, runs as non-root `mcpuser`, entrypoint `python <name>_server.py`).
2. **`~/.docker/mcp/catalogs/custom.yaml`**: a catalog entry with `image`, a `tools:` list and `secrets:` (secret name mapped to an env var).
3. **`~/.docker/mcp/registry.yaml`**: an entry that must sit **under** the `registry:` key, not at the root.
4. **Claude Desktop config**: the gateway's `docker run` args must include the custom catalog.
5. **Secrets**: set with `docker mcp secret set`. The server reads them from env vars, for example `os.environ.get("X_API_TOKEN", "")`.

`docs/custom-servers.md`, `docs/docker-gateway.md` and `docs/troubleshooting.md` cover this in detail. Section 2 of the builder prompt has the full YAML/JSON templates.

## Server code conventions (from the builder prompt's CRITICAL RULES)

Any MCP server added here (see `dice_server.py`) must follow these rules. They exist because the gateway and Claude Desktop break when they aren't followed:

- Use `FastMCP("name")` with **no `prompt` parameter** and **no `@mcp.prompt()` decorators**.
- Tool docstrings must be **a single line**. Multi-line docstrings cause gateway panics.
- Parameters must be plain `str` with **empty-string defaults** (`param: str = ""`). Don't use `None` defaults or `typing` hints (`Optional`, `List[...]`, etc.). Convert to int or other types inside the tool.
- Every tool returns a formatted string. Catch exceptions and return `"❌ Error: ..."` instead of raising.
- Log only to **stderr**, because stdout carries the stdio MCP transport. Start with `mcp.run(transport='stdio')`.
- When a server is added to the catalog, update its `tools:` list there, or the tools won't appear in the client.

## Repo quirks

- `mcp-builder-prompt/mcp-builder-prompt.md` uses `&nbsp;` entities for indentation inside its code blocks. Keep them when editing so the prompt renders as intended.
- `examples/dice-roller/` holds both `README.md` (repo-facing) and `readme.txt` (the builder prompt's generated-output format). They overlap on purpose.
- The README mentions Toggl and Kali servers from the video, but they aren't included. A cleanup commit removed references to incomplete examples, so don't reintroduce links to them.
