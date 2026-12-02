// Tool registry shared by the stdio and Cloudflare Worker entries.
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import {
  batchQueryPackages,
  BUNDLE_URL,
  CHECK_URL,
  checkFixedVersions,
  FREE_SERVERS_URL,
  getVulnerability,
  InputError,
  queryByCommit,
  queryPackageVulns,
  REPO,
  SERVICES_URL,
} from './core.js';
import type { FetchText } from './types.js';

export const VERSION = '1.0.0';

export const META = {
  alias: 'osv-supply-chain-vulnerabilities',
  metaDescription:
    'Live open-source supply chain vulnerability intelligence MCP server powered by Google OSV.dev across npm, PyPI, Go, crates.io, Maven, NuGet, and git commits. Free keyless hosted endpoint.',
  intro:
    'Live open-source supply chain vulnerability intelligence from Google OSV.dev for AppSec, DevSecOps, and SBOM triage across npm, PyPI, Go, crates.io, Maven, NuGet, Packagist, and git commits.',
};

export const TOOL_INFO = [
  {
    name: 'query_package_vulns',
    blurb:
      'Query OSV.dev for known vulnerabilities affecting an open-source package by ecosystem, package name, and optional version.',
  },
  {
    name: 'batch_query_packages',
    blurb:
      'Batch-query up to 25 packages at once via OSV.dev /v1/querybatch for fast package.json, requirements.txt, and SBOM triage.',
  },
  {
    name: 'get_vulnerability',
    blurb:
      'Fetch complete OSV.dev advisory details by ID (GHSA, CVE, PYSEC, GO, RUSTSEC) including severity, CVSS, CWEs, affected ranges, and fixed versions.',
  },
  {
    name: 'query_by_commit',
    blurb:
      'Query OSV.dev by git commit hash to identify vulnerabilities in vendored C, C++, Go, or open-source repository commits.',
  },
  {
    name: 'check_fixed_versions',
    blurb:
      'Summarize all patched and fixed versions for a package and identify the highest recommended upgrade target.',
  },
];

const RO = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
} as const;

function ok(data: Record<string, unknown> & { summary: string }) {
  return {
    content: [{ type: 'text' as const, text: `${data.summary}\n\n${JSON.stringify(data, null, 2)}` }],
    structuredContent: data,
  };
}

function fail(e: unknown) {
  const msg = e instanceof Error ? e.message : String(e);
  return {
    isError: true,
    content: [
      {
        type: 'text' as const,
        text: `${e instanceof InputError ? 'Error' : 'Upstream OSV.dev API error'}: ${msg}`,
      },
    ],
  };
}

const wrap = <A>(fn: (a: A) => unknown) => async (a: A) => {
  try {
    return ok((await fn(a)) as Record<string, unknown> & { summary: string });
  } catch (e) {
    return fail(e);
  }
};

export function createServer(fetchText: FetchText): McpServer {
  const server = new McpServer({ name: REPO, version: VERSION, websiteUrl: FREE_SERVERS_URL } as any, {
    instructions:
      'Live open-source supply chain vulnerability intelligence from Google OSV.dev (no API key required). ' +
      'Use query_package_vulns to check a single package in npm, PyPI, Go, crates.io, Maven, NuGet, Packagist, or any OSV ecosystem; ' +
      'batch_query_packages to triage up to 25 SBOM dependencies in one request; ' +
      'get_vulnerability to inspect full GHSA, CVE, PYSEC, GO, or RUSTSEC advisories; ' +
      'query_by_commit to check vendored git commit hashes; ' +
      'and check_fixed_versions to extract patched versions and recommended upgrade targets. ' +
      `Explore more free live-data MCP servers at ${FREE_SERVERS_URL}, run automated MCP checks at ${CHECK_URL}, request a security audit at ${SERVICES_URL}, or get commercial MCP tools in the Zovo Pro Bundle at ${BUNDLE_URL}.`,
  });

  server.registerTool(
    'query_package_vulns',
    {
      title: 'Query package vulnerabilities',
      description:
        'Query OSV.dev (/v1/query) for known vulnerabilities in an open-source package by ecosystem, package name, and optional version.',
      inputSchema: {
        ecosystem: z
          .string()
          .describe('Package ecosystem (e.g. "npm", "PyPI", "Go", "crates.io", "Maven", "NuGet", "Packagist", "RubyGems").'),
        package: z
          .string()
          .describe('Package name within the ecosystem (e.g. "lodash", "django", "stdlib", "serde", "org.apache.logging.log4j:log4j-core").'),
        version: z
          .string()
          .optional()
          .describe('Optional specific package version to check (e.g. "4.17.20"). Omit to list all known advisories for the package.'),
        limit: z
          .number()
          .int()
          .min(1)
          .max(100)
          .optional()
          .describe('Maximum number of vulnerabilities to return (1 to 100, default 20).'),
        page_token: z
          .string()
          .optional()
          .describe('Optional OSV.dev pagination token from a previous response.'),
      },
      annotations: RO,
    },
    wrap((args) => queryPackageVulns(fetchText, args))
  );

  server.registerTool(
    'batch_query_packages',
    {
      title: 'Batch query packages for SBOM triage',
      description:
        'Query OSV.dev (/v1/querybatch) for up to 25 open-source packages at once. Ideal for triaging package.json, requirements.txt, go.mod, or Cargo.lock dependencies.',
      inputSchema: {
        packages: z
          .array(
            z.object({
              ecosystem: z.string().describe('Package ecosystem (e.g. "npm", "PyPI", "Go", "crates.io", "Maven").'),
              package: z.string().describe('Package name.'),
              version: z.string().optional().describe('Optional package version.'),
            })
          )
          .min(1)
          .max(25)
          .describe('Array of 1 to 25 package entries to check in a single batch request.'),
      },
      annotations: RO,
    },
    wrap((args) => batchQueryPackages(fetchText, args))
  );

  server.registerTool(
    'get_vulnerability',
    {
      title: 'Get vulnerability advisory details',
      description:
        'Fetch full OSV.dev advisory details (/v1/vulns/{id}) for a GHSA, CVE, PYSEC, GO, RUSTSEC, or OSV identifier, including severity, CVSS, CWEs, affected ranges, and fixed versions.',
      inputSchema: {
        id: z
          .string()
          .describe('OSV vulnerability identifier (e.g. "GHSA-jf85-cpcp-j695", "CVE-2021-44228", "PYSEC-2023-74", "GO-2022-0969", "RUSTSEC-2020-0071").'),
      },
      annotations: RO,
    },
    wrap((args) => getVulnerability(fetchText, args))
  );

  server.registerTool(
    'query_by_commit',
    {
      title: 'Query vulnerabilities by git commit',
      description:
        'Query OSV.dev (/v1/query) by git commit SHA to detect known vulnerabilities in vendored C, C++, Go, or open-source repository commits.',
      inputSchema: {
        commit: z
          .string()
          .describe('Git commit SHA hash (7 to 40 hexadecimal characters, e.g. "6879efc2c1596d11a6a6ad296f80063b558d5e0f").'),
        limit: z
          .number()
          .int()
          .min(1)
          .max(100)
          .optional()
          .describe('Maximum number of vulnerabilities to return (1 to 100, default 20).'),
      },
      annotations: RO,
    },
    wrap((args) => queryByCommit(fetchText, args))
  );

  server.registerTool(
    'check_fixed_versions',
    {
      title: 'Check fixed versions and upgrade targets',
      description:
        'Query OSV.dev for a package and ecosystem (with optional current version) and return a clean summary of patched versions, unpatched advisories, and the highest recommended upgrade target.',
      inputSchema: {
        ecosystem: z
          .string()
          .describe('Package ecosystem (e.g. "npm", "PyPI", "Go", "crates.io", "Maven", "NuGet", "Packagist").'),
        package: z
          .string()
          .describe('Package name within the ecosystem (e.g. "lodash", "requests").'),
        version: z
          .string()
          .optional()
          .describe('Optional currently installed version to inspect for upgrade targets (e.g. "4.17.20").'),
      },
      annotations: RO,
    },
    wrap((args) => checkFixedVersions(fetchText, args))
  );

  return server;
}
