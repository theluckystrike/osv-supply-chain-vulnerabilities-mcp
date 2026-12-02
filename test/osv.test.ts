import { describe, it, expect, vi, afterEach } from 'vitest';
import {
  batchQueryPackages,
  checkFixedVersions,
  getVulnerability,
  InputError,
  normalizeEcosystem,
  queryByCommit,
  queryPackageVulns,
} from '../src/core.js';
import worker from '../src/worker.js';
import type { FetchOpts, FetchText } from '../src/types.js';

const MOCK_LODASH_VULN = {
  id: 'GHSA-29mw-wpgm-hmr9',
  summary: 'Regular Expression Denial of Service (ReDoS) in lodash',
  details: 'All versions of package lodash prior to 4.17.21 are vulnerable.',
  aliases: ['CVE-2020-28500'],
  modified: '2025-09-29T21:12:31Z',
  published: '2021-02-15T00:00:00Z',
  severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L' }],
  database_specific: {
    severity: 'MODERATE',
    cwe_ids: ['CWE-400'],
    github_reviewed: true,
  },
  affected: [
    {
      package: { name: 'lodash', ecosystem: 'npm', purl: 'pkg:npm/lodash' },
      ranges: [
        {
          type: 'SEMVER',
          events: [{ introduced: '0' }, { fixed: '4.17.21' }],
        },
      ],
      versions: ['4.17.19', '4.17.20'],
    },
  ],
  references: [
    { type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2020-28500' },
  ],
};

const MOCK_UNPATCHED_VULN = {
  id: 'GHSA-xxxx-yyyy-zzzz',
  summary: 'Unpatched edge-case issue',
  aliases: ['CVE-2026-99999'],
  database_specific: { severity: 'LOW' },
  affected: [
    {
      package: { name: 'lodash', ecosystem: 'npm' },
      ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }],
    },
  ],
};

async function rpc(method: string, params: Record<string, unknown>, version?: string) {
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'user-agent': 'Claude-User',
  };
  if (version !== undefined) headers['mcp-protocol-version'] = version;
  const res = await worker.fetch(
    new Request('https://worker.test/mcp', {
      method: 'POST',
      headers,
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    })
  );
  return { status: res.status, text: await res.text(), headers: res.headers };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('core OSV.dev tools', () => {
  it('normalizes common ecosystem aliases case-insensitively', () => {
    expect(normalizeEcosystem('npm')).toBe('npm');
    expect(normalizeEcosystem('pypi')).toBe('PyPI');
    expect(normalizeEcosystem('go')).toBe('Go');
    expect(normalizeEcosystem('cargo')).toBe('crates.io');
    expect(normalizeEcosystem('maven')).toBe('Maven');
    expect(normalizeEcosystem('nuget')).toBe('NuGet');
    expect(normalizeEcosystem('packagist')).toBe('Packagist');
    expect(normalizeEcosystem('CustomEco')).toBe('CustomEco');
    expect(() => normalizeEcosystem('   ')).toThrow(InputError);
  });

  it('query_package_vulns sends POST /v1/query and formats advisories', async () => {
    let capturedUrl = '';
    let capturedOpts: FetchOpts | undefined;
    const mockFetch: FetchText = async (url, opts) => {
      capturedUrl = url;
      capturedOpts = opts;
      return JSON.stringify({ vulns: [MOCK_LODASH_VULN] });
    };

    const res = await queryPackageVulns(mockFetch, {
      ecosystem: 'npm',
      package: 'lodash',
      version: '4.17.20',
    });

    expect(capturedUrl).toBe('https://api.osv.dev/v1/query');
    expect(capturedOpts?.method).toBe('POST');
    expect(JSON.parse(capturedOpts?.body ?? '{}')).toEqual({
      package: { name: 'lodash', ecosystem: 'npm' },
      version: '4.17.20',
    });
    expect(res.total_returned).toBe(1);
    expect(res.vulnerabilities[0].id).toBe('GHSA-29mw-wpgm-hmr9');
    expect(res.vulnerabilities[0].fixed_versions).toEqual(['4.17.21']);
    expect(res.summary).toContain('Found 1 OSV vulnerability');
  });

  it('query_package_vulns handles clean packages with zero vulnerabilities', async () => {
    const mockFetch: FetchText = async () => JSON.stringify({});
    const res = await queryPackageVulns(mockFetch, {
      ecosystem: 'pypi',
      package: 'clean-pkg',
      version: '2.0.0',
    });
    expect(res.query.ecosystem).toBe('PyPI');
    expect(res.total_returned).toBe(0);
    expect(res.vulnerabilities).toEqual([]);
    expect(res.summary).toContain('No known OSV vulnerabilities');
  });

  it('batch_query_packages handles mixed vulnerable and clean packages', async () => {
    const mockFetch: FetchText = async (url, opts) => {
      expect(url).toBe('https://api.osv.dev/v1/querybatch');
      expect(opts?.method).toBe('POST');
      return JSON.stringify({
        results: [
          { vulns: [{ id: 'GHSA-29mw-wpgm-hmr9', modified: '2025-09-29T21:12:31Z' }] },
          {},
        ],
      });
    };

    const res = await batchQueryPackages(mockFetch, {
      packages: [
        { ecosystem: 'npm', package: 'lodash', version: '4.17.20' },
        { ecosystem: 'pypi', package: 'requests', version: '2.32.3' },
      ],
    });

    expect(res.packages_checked).toBe(2);
    expect(res.vulnerable_packages).toBe(1);
    expect(res.clean_packages).toBe(1);
    expect(res.total_advisories).toBe(1);
    expect(res.results[0].vulnerable).toBe(true);
    expect(res.results[1].vulnerable).toBe(false);
    expect(res.results[1].ecosystem).toBe('PyPI');
  });

  it('batch_query_packages rejects empty arrays and batches over 25 items', async () => {
    const noopFetch: FetchText = async () => '{}';
    await expect(batchQueryPackages(noopFetch, { packages: [] })).rejects.toThrow(InputError);
    const tooMany = Array.from({ length: 26 }, (_, i) => ({
      ecosystem: 'npm',
      package: `pkg-${i}`,
    }));
    await expect(batchQueryPackages(noopFetch, { packages: tooMany })).rejects.toThrow(InputError);
  });

  it('get_vulnerability fetches GET /v1/vulns/{id} and parses full advisory', async () => {
    const mockFetch: FetchText = async (url, opts) => {
      expect(url).toBe('https://api.osv.dev/v1/vulns/GHSA-jf85-cpcp-j695');
      expect(opts?.method).toBe('GET');
      return JSON.stringify({
        ...MOCK_LODASH_VULN,
        id: 'GHSA-jf85-cpcp-j695',
        summary: 'Prototype Pollution in lodash',
      });
    };

    const res = await getVulnerability(mockFetch, { id: 'GHSA-jf85-cpcp-j695' });
    expect(res.id).toBe('GHSA-jf85-cpcp-j695');
    expect(res.title).toBe('Prototype Pollution in lodash');
    expect(res.cwe_ids).toEqual(['CWE-400']);
    expect(res.fixed_versions).toEqual(['4.17.21']);
    expect(res.affected.length).toBe(1);
  });

  it('get_vulnerability rejects invalid vulnerability IDs', async () => {
    const noopFetch: FetchText = async () => '{}';
    await expect(getVulnerability(noopFetch, { id: '' })).rejects.toThrow(InputError);
    await expect(getVulnerability(noopFetch, { id: '../etc/passwd' })).rejects.toThrow(InputError);
  });

  it('query_by_commit sends commit hash to /v1/query and validates hex SHA', async () => {
    const commit = '6879efc2c1596d11a6a6ad296f80063b558d5e0f';
    const mockFetch: FetchText = async (url, opts) => {
      expect(url).toBe('https://api.osv.dev/v1/query');
      expect(JSON.parse(opts?.body ?? '{}')).toEqual({ commit });
      return JSON.stringify({ vulns: [MOCK_LODASH_VULN] });
    };

    const res = await queryByCommit(mockFetch, { commit });
    expect(res.commit).toBe(commit);
    expect(res.total_returned).toBe(1);

    await expect(queryByCommit(mockFetch, { commit: 'not-a-sha!' })).rejects.toThrow(InputError);
    await expect(queryByCommit(mockFetch, { commit: 'abc' })).rejects.toThrow(InputError);
  });

  it('check_fixed_versions sorts semver targets and reports unpatched advisories', async () => {
    const mockFetch: FetchText = async () =>
      JSON.stringify({
        vulns: [
          {
            ...MOCK_LODASH_VULN,
            affected: [
              {
                package: { name: 'lodash', ecosystem: 'npm' },
                ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.12' }] }],
              },
            ],
          },
          MOCK_LODASH_VULN,
          MOCK_UNPATCHED_VULN,
        ],
      });

    const res = await checkFixedVersions(mockFetch, {
      ecosystem: 'npm',
      package: 'lodash',
      version: '4.17.11',
    });

    expect(res.vulnerability_count).toBe(3);
    expect(res.all_fixed_versions).toEqual(['4.17.12', '4.17.21']);
    expect(res.recommended_upgrade_target).toBe('4.17.21');
    expect(res.unpatched_advisory_ids).toEqual(['GHSA-xxxx-yyyy-zzzz']);
    expect(res.summary).toContain('4.17.21');
  });
});

describe('MCP Worker protocol and HTTP transport', () => {
  it('initialize negotiates 2026-07-28 to 2025-11-25 cleanly', async () => {
    const r = await rpc(
      'initialize',
      {
        protocolVersion: '2026-07-28',
        capabilities: {},
        clientInfo: { name: 'vitest-client', version: '1.0.0' },
      },
      '2026-07-28'
    );
    expect(r.status).toBe(200);
    const parsed = JSON.parse(r.text);
    expect(parsed.result.protocolVersion).toBe('2025-11-25');
    expect(parsed.result.serverInfo.name).toBe('osv-supply-chain-vulnerabilities-mcp');
  });

  it('tools/list serves 2026-07-28 with 5 tools, titles, and all 4 Grade A annotations', async () => {
    const r = await rpc('tools/list', {}, '2026-07-28');
    expect(r.status).toBe(200);
    const parsed = JSON.parse(r.text);
    const tools = parsed.result.tools;
    expect(tools).toHaveLength(5);

    const names = tools.map((t: { name: string }) => t.name);
    expect(names).toEqual([
      'query_package_vulns',
      'batch_query_packages',
      'get_vulnerability',
      'query_by_commit',
      'check_fixed_versions',
    ]);

    for (const t of tools) {
      expect(t.title).toBeTruthy();
      expect(t.annotations?.readOnlyHint).toBe(true);
      expect(t.annotations?.destructiveHint).toBe(false);
      expect(t.annotations?.idempotentHint).toBe(true);
      expect(t.annotations?.openWorldHint).toBe(true);
    }
  });

  it('tools/call executes query_package_vulns through Worker transport', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(JSON.stringify({ vulns: [MOCK_LODASH_VULN] }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })
    );

    const r = await rpc(
      'tools/call',
      {
        name: 'query_package_vulns',
        arguments: { ecosystem: 'npm', package: 'lodash', version: '4.17.20' },
      },
      '2026-07-28'
    );
    expect(r.status).toBe(200);
    const parsed = JSON.parse(r.text);
    expect(parsed.result.isError).toBeFalsy();
    expect(parsed.result.structuredContent.total_returned).toBe(1);
    expect(parsed.result.structuredContent.vulnerabilities[0].id).toBe('GHSA-29mw-wpgm-hmr9');
  });

  it('tools/call surfaces upstream HTTP 404 as isError tool response', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 })
    );

    const r = await rpc(
      'tools/call',
      {
        name: 'get_vulnerability',
        arguments: { id: 'GHSA-0000-0000-0000' },
      },
      '2026-07-28'
    );
    expect(r.status).toBe(200);
    const parsed = JSON.parse(r.text);
    expect(parsed.result.isError).toBe(true);
    expect(parsed.result.content[0].text).toContain('HTTP 404');
  });

  it('rejects malformed and unsupported older protocol versions with 400', async () => {
    for (const v of ['2026-7-28', 'latest', '2024-01-01']) {
      const r = await rpc('tools/list', {}, v);
      expect(r.status).toBe(400);
      expect(r.text).toMatch(/Unsupported protocol version/);
    }
  });

  it('serves /health, / landing page, OPTIONS CORS, and 405 on GET /mcp', async () => {
    const health = await worker.fetch(new Request('https://worker.test/health'));
    expect(health.status).toBe(200);
    const healthJson = await health.json();
    expect(healthJson).toEqual({
      ok: true,
      name: 'osv-supply-chain-vulnerabilities-mcp',
      version: '1.0.0',
    });

    const home = await worker.fetch(new Request('https://worker.test/'));
    expect(home.status).toBe(200);
    expect(await home.text()).toContain('osv-supply-chain-vulnerabilities-mcp');

    const opt = await worker.fetch(new Request('https://worker.test/mcp', { method: 'OPTIONS' }));
    expect(opt.status).toBe(204);
    expect(opt.headers.get('access-control-allow-origin')).toBe('*');

    const getMcp = await worker.fetch(new Request('https://worker.test/mcp', { method: 'GET' }));
    expect(getMcp.status).toBe(405);
  });
});
