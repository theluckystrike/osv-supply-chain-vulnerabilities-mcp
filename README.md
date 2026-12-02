# osv-supply-chain-vulnerabilities-mcp

Live open-source supply chain vulnerability intelligence from Google OSV.dev over Model Context Protocol (MCP). It queries the official public OSV.dev v1 API across npm, PyPI, Go, crates.io, Maven, NuGet, Packagist, and git commits with zero API keys and zero sign-up.

## Hosted endpoint

Point any Streamable HTTP MCP client straight at the free Cloudflare Worker endpoint.

```text
https://osv-supply-chain-vulnerabilities-mcp.lipmichal.workers.dev/mcp
```

## Available tools

| Tool | Purpose |
| --- | --- |
| `query_package_vulns` | Query OSV.dev for known vulnerabilities affecting an open-source package by package registry, package name, and optional version |
| `batch_query_packages` | Check up to 25 packages in one `/v1/querybatch` request for fast `package.json`, `requirements.txt`, `go.mod`, or SBOM triage |
| `get_vulnerability` | Fetch full advisory details for a GHSA, CVE, PYSEC, GO, or RUSTSEC identifier including CVSS scores, CWEs, affected ranges, and fixed versions |
| `query_by_commit` | Query OSV.dev by git commit SHA to spot known vulnerabilities in vendored C, C++, Go, or open-source repository commits |
| `check_fixed_versions` | Summarize patched versions across all advisories for a package and surface the highest recommended upgrade target |

## Client configuration

Add the remote URL to Claude Desktop, Cursor, or VS Code MCP settings.

```json
{
  "mcpServers": {
    "osv-supply-chain-vulnerabilities": {
      "url": "https://osv-supply-chain-vulnerabilities-mcp.lipmichal.workers.dev/mcp"
    }
  }
}
```

## Run locally over stdio

Build and start the local stdio transport with Node 20 or newer.

```bash
npm install
npm run build
npm start
```

## Caching and protocol compliance

Requests to `api.osv.dev` send `User-Agent: McpStamp-OsvSupplyChain/1.0 (support@zovo.one)`. Cloudflare Worker caching stores HTTP 2xx GET advisory lookups while sending POST package queries directly to OSV.dev so triage answers stay current and upstream errors never get cached. Every tool declares read-only, non-destructive, idempotent, open-world annotations and negotiates protocol version `2026-07-28` cleanly to `2025-11-25`.

## More MCP Servers and Readiness Check

This server is part of the public MCP directory maintained by MCPStamp and Zovo.

- [Free live-data MCP directory](https://mcpstamp.com/free-servers/) with hosted keyless endpoints and client setup guides.
- [Free MCP readiness checker](https://mcpstamp.com/check/) to score any MCP server for Claude, ChatGPT, and registry submission.
- [MCP Readiness Audit ($490)](https://mcpstamp.com/services/#audit) for teams shipping a production server who want a hands-on security, schema, and store review.
- [Zovo Pro MCP Bundle ($39 one-time)](https://mcp.zovo.one/buy/bundle?src=gh.osv-supply-chain-vulnerabilities-mcp) with hosted commercial servers and priority endpoints.
