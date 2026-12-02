import type {
  FetchText,
  OsvAffected,
  OsvBatchResponse,
  OsvQueryResponse,
  OsvVuln,
} from './types.js';

export const REPO = 'osv-supply-chain-vulnerabilities-mcp';
export const OSV_API_BASE = 'https://api.osv.dev/v1';
export const FREE_SERVERS_URL = 'https://mcpstamp.com/free-servers/';
export const CHECK_URL = 'https://mcpstamp.com/check/';
export const SERVICES_URL = 'https://mcpstamp.com/services/#audit';
export const BUNDLE_URL = `https://mcp.zovo.one/buy/bundle?src=gh.${REPO}`;

export class InputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InputError';
  }
}

const ECOSYSTEM_ALIASES: Record<string, string> = {
  npm: 'npm',
  pypi: 'PyPI',
  python: 'PyPI',
  pip: 'PyPI',
  go: 'Go',
  golang: 'Go',
  'crates.io': 'crates.io',
  cargo: 'crates.io',
  rust: 'crates.io',
  maven: 'Maven',
  java: 'Maven',
  nuget: 'NuGet',
  dotnet: 'NuGet',
  packagist: 'Packagist',
  composer: 'Packagist',
  php: 'Packagist',
  rubygems: 'RubyGems',
  ruby: 'RubyGems',
  hex: 'Hex',
  pub: 'Pub',
  dart: 'Pub',
  swifturl: 'SwiftURL',
  debian: 'Debian',
  alpine: 'Alpine',
  ubuntu: 'Ubuntu',
  linux: 'Linux',
  'oss-fuzz': 'OSS-Fuzz',
  'github actions': 'GitHub Actions',
  cran: 'CRAN',
  bioconductor: 'Bioconductor',
  bitnami: 'Bitnami',
  chainguard: 'Chainguard',
  wolfi: 'Wolfi',
};

export function normalizeEcosystem(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) throw new InputError('ecosystem is required (e.g. npm, PyPI, Go, crates.io, Maven, NuGet, Packagist).');
  const mapped = ECOSYSTEM_ALIASES[trimmed.toLowerCase()];
  return mapped ?? trimmed;
}

function normalizePackageName(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) throw new InputError('package name is required.');
  return trimmed;
}

function trimDetails(text?: string, maxLen = 1200): string | null {
  if (!text) return null;
  const cleaned = text.trim();
  if (cleaned.length <= maxLen) return cleaned;
  return `${cleaned.slice(0, maxLen).trimEnd()}...`;
}

export function extractFixedVersions(affected?: OsvAffected[], targetPkg?: string, targetEco?: string): string[] {
  if (!affected?.length) return [];
  const fixed = new Set<string>();
  const normPkg = targetPkg?.toLowerCase();
  const normEco = targetEco?.toLowerCase();

  for (const item of affected) {
    if (normPkg && item.package?.name && item.package.name.toLowerCase() !== normPkg) continue;
    if (normEco && item.package?.ecosystem && item.package.ecosystem.toLowerCase() !== normEco) continue;
    for (const range of item.ranges ?? []) {
      for (const ev of range.events ?? []) {
        if (ev.fixed) fixed.add(ev.fixed);
      }
    }
  }
  return sortVersions([...fixed]);
}

function parseSemverParts(v: string): number[] | null {
  const cleaned = v.replace(/^v/i, '').split(/[-+]/)[0];
  if (!/^\d+(\.\d+)*$/.test(cleaned)) return null;
  return cleaned.split('.').map((n) => Number(n));
}

export function compareVersions(a: string, b: string): number {
  const pa = parseSemverParts(a);
  const pb = parseSemverParts(b);
  if (pa && pb) {
    const len = Math.max(pa.length, pb.length);
    for (let i = 0; i < len; i++) {
      const da = pa[i] ?? 0;
      const db = pb[i] ?? 0;
      if (da !== db) return da - db;
    }
    return a.localeCompare(b);
  }
  return a.localeCompare(b);
}

export function sortVersions(versions: string[]): string[] {
  return [...versions].sort(compareVersions);
}

function summarizeVuln(v: OsvVuln, targetPkg?: string, targetEco?: string) {
  const fixedVersions = extractFixedVersions(v.affected, targetPkg, targetEco);
  const fallbackFixed =
    fixedVersions.length > 0 ? fixedVersions : extractFixedVersions(v.affected);

  return {
    id: v.id,
    summary: v.summary ?? null,
    aliases: v.aliases ?? [],
    severity: v.severity ?? [],
    database_severity: v.database_specific?.severity ?? null,
    cwe_ids: v.database_specific?.cwe_ids ?? [],
    published: v.published ?? null,
    modified: v.modified ?? null,
    fixed_versions: fallbackFixed,
    reference_urls: (v.references ?? []).slice(0, 5).map((r) => r.url).filter(Boolean),
  };
}

export interface QueryPackageVulnsInput {
  ecosystem: string;
  package: string;
  version?: string;
  limit?: number;
  page_token?: string;
}

export async function queryPackageVulns(fetchText: FetchText, input: QueryPackageVulnsInput) {
  const ecosystem = normalizeEcosystem(input.ecosystem);
  const pkgName = normalizePackageName(input.package);
  const version = input.version?.trim() || undefined;
  const limit = Math.min(100, Math.max(1, input.limit ?? 20));

  const payload: Record<string, unknown> = {
    package: { name: pkgName, ecosystem },
  };
  if (version) payload.version = version;
  if (input.page_token?.trim()) payload.page_token = input.page_token.trim();

  const raw = await fetchText(`${OSV_API_BASE}/query`, {
    method: 'POST',
    body: JSON.stringify(payload),
    cacheTtl: 300,
  });
  const data = JSON.parse(raw) as OsvQueryResponse;
  const allVulns = data.vulns ?? [];
  const sliced = allVulns.slice(0, limit).map((v) => summarizeVuln(v, pkgName, ecosystem));

  const targetLabel = version ? `${ecosystem}/${pkgName}@${version}` : `${ecosystem}/${pkgName}`;
  const summary =
    allVulns.length === 0
      ? `No known OSV vulnerabilities found for ${targetLabel}.`
      : `Found ${allVulns.length} OSV vulnerabilit${allVulns.length === 1 ? 'y' : 'ies'} for ${targetLabel} (showing ${sliced.length}).`;

  return {
    summary,
    source: 'OSV.dev API v1',
    query: { ecosystem, package: pkgName, version: version ?? null },
    total_returned: allVulns.length,
    shown: sliced.length,
    next_page_token: data.next_page_token ?? null,
    vulnerabilities: sliced,
  };
}

export interface BatchPackageItem {
  ecosystem: string;
  package: string;
  version?: string;
}

export interface BatchQueryPackagesInput {
  packages: BatchPackageItem[];
}

export async function batchQueryPackages(fetchText: FetchText, input: BatchQueryPackagesInput) {
  if (!Array.isArray(input.packages) || input.packages.length === 0) {
    throw new InputError('packages must be a non-empty array of 1 to 25 package objects.');
  }
  if (input.packages.length > 25) {
    throw new InputError(`batch_query_packages supports at most 25 packages per request (received ${input.packages.length}).`);
  }

  const normalized = input.packages.map((item, idx) => {
    if (!item || typeof item !== 'object') {
      throw new InputError(`packages[${idx}] must be an object with ecosystem and package.`);
    }
    const ecosystem = normalizeEcosystem(item.ecosystem ?? '');
    const pkgName = normalizePackageName(item.package ?? '');
    const version = item.version?.trim() || undefined;
    return { ecosystem, package: pkgName, version };
  });

  const queries = normalized.map((p) => {
    const q: Record<string, unknown> = { package: { name: p.package, ecosystem: p.ecosystem } };
    if (p.version) q.version = p.version;
    return q;
  });

  const raw = await fetchText(`${OSV_API_BASE}/querybatch`, {
    method: 'POST',
    body: JSON.stringify({ queries }),
    cacheTtl: 300,
  });
  const data = JSON.parse(raw) as OsvBatchResponse;
  const rawResults = data.results ?? [];

  let vulnerablePackages = 0;
  let totalAdvisories = 0;

  const results = normalized.map((pkg, i) => {
    const entry = rawResults[i] ?? {};
    const vulns = entry.vulns ?? [];
    if (vulns.length > 0) vulnerablePackages += 1;
    totalAdvisories += vulns.length;
    return {
      ecosystem: pkg.ecosystem,
      package: pkg.package,
      version: pkg.version ?? null,
      vulnerable: vulns.length > 0,
      vuln_count: vulns.length,
      vulns: vulns.map((v) => ({ id: v.id, modified: v.modified ?? null })),
      next_page_token: entry.next_page_token ?? null,
    };
  });

  const cleanPackages = normalized.length - vulnerablePackages;
  const summary = `Checked ${normalized.length} package${normalized.length === 1 ? '' : 's'}: ${vulnerablePackages} vulnerable (${totalAdvisories} advisory match${totalAdvisories === 1 ? '' : 'es'}), ${cleanPackages} clean.`;

  return {
    summary,
    source: 'OSV.dev API v1',
    packages_checked: normalized.length,
    vulnerable_packages: vulnerablePackages,
    clean_packages: cleanPackages,
    total_advisories: totalAdvisories,
    results,
  };
}

export interface GetVulnerabilityInput {
  id: string;
}

export async function getVulnerability(fetchText: FetchText, input: GetVulnerabilityInput) {
  const id = input.id?.trim();
  if (!id) throw new InputError('id is required (e.g. GHSA-jf85-cpcp-j695, CVE-2021-44228, PYSEC-2023-74, GO-2022-0969, RUSTSEC-2020-0071).');
  if (!/^[A-Za-z0-9._-]+$/.test(id)) {
    throw new InputError(`Invalid vulnerability ID format: "${id}".`);
  }

  const raw = await fetchText(`${OSV_API_BASE}/vulns/${encodeURIComponent(id)}`, {
    method: 'GET',
    cacheTtl: 900,
  });
  const v = JSON.parse(raw) as OsvVuln;

  const affected = (v.affected ?? []).map((a) => ({
    ecosystem: a.package?.ecosystem ?? null,
    package: a.package?.name ?? null,
    purl: a.package?.purl ?? null,
    ranges: (a.ranges ?? []).map((r) => ({
      type: r.type ?? null,
      repo: r.repo ?? null,
      events: r.events ?? [],
    })),
    versions_count: a.versions?.length ?? 0,
    sample_versions: (a.versions ?? []).slice(0, 10),
  }));

  const fixedVersions = extractFixedVersions(v.affected);
  const titlePart = v.summary ? ` - ${v.summary}` : '';
  const summary = `${v.id}${titlePart} (${fixedVersions.length} fixed version${fixedVersions.length === 1 ? '' : 's'} listed).`;

  return {
    summary,
    source: 'OSV.dev API v1',
    id: v.id,
    title: v.summary ?? null,
    details: trimDetails(v.details, 2000),
    aliases: v.aliases ?? [],
    published: v.published ?? null,
    modified: v.modified ?? null,
    withdrawn: v.withdrawn ?? null,
    severity: v.severity ?? [],
    database_severity: v.database_specific?.severity ?? null,
    cwe_ids: v.database_specific?.cwe_ids ?? [],
    github_reviewed: v.database_specific?.github_reviewed ?? null,
    fixed_versions: fixedVersions,
    affected,
    references: (v.references ?? []).slice(0, 15).map((r) => ({ type: r.type ?? 'WEB', url: r.url ?? '' })),
  };
}

export interface QueryByCommitInput {
  commit: string;
  limit?: number;
}

export async function queryByCommit(fetchText: FetchText, input: QueryByCommitInput) {
  const commit = input.commit?.trim();
  if (!commit || !/^[0-9a-fA-F]{7,40}$/.test(commit)) {
    throw new InputError('commit must be a valid git commit hash (7 to 40 hexadecimal characters).');
  }
  const limit = Math.min(100, Math.max(1, input.limit ?? 20));

  const raw = await fetchText(`${OSV_API_BASE}/query`, {
    method: 'POST',
    body: JSON.stringify({ commit }),
    cacheTtl: 300,
  });
  const data = JSON.parse(raw) as OsvQueryResponse;
  const allVulns = data.vulns ?? [];
  const sliced = allVulns.slice(0, limit).map((v) => summarizeVuln(v));

  const summary =
    allVulns.length === 0
      ? `No known OSV vulnerabilities found for git commit ${commit}.`
      : `Found ${allVulns.length} OSV vulnerabilit${allVulns.length === 1 ? 'y' : 'ies'} for git commit ${commit} (showing ${sliced.length}).`;

  return {
    summary,
    source: 'OSV.dev API v1',
    commit,
    total_returned: allVulns.length,
    shown: sliced.length,
    next_page_token: data.next_page_token ?? null,
    vulnerabilities: sliced,
  };
}

export interface CheckFixedVersionsInput {
  ecosystem: string;
  package: string;
  version?: string;
}

export async function checkFixedVersions(fetchText: FetchText, input: CheckFixedVersionsInput) {
  const ecosystem = normalizeEcosystem(input.ecosystem);
  const pkgName = normalizePackageName(input.package);
  const version = input.version?.trim() || undefined;

  const payload: Record<string, unknown> = {
    package: { name: pkgName, ecosystem },
  };
  if (version) payload.version = version;

  const raw = await fetchText(`${OSV_API_BASE}/query`, {
    method: 'POST',
    body: JSON.stringify(payload),
    cacheTtl: 300,
  });
  const data = JSON.parse(raw) as OsvQueryResponse;
  const vulns = data.vulns ?? [];

  const allFixed = new Set<string>();
  const unpatchedIds: string[] = [];
  const advisoryFixes = vulns.map((v) => {
    const fixed = extractFixedVersions(v.affected, pkgName, ecosystem);
    const effectiveFixed = fixed.length > 0 ? fixed : extractFixedVersions(v.affected);
    for (const fv of effectiveFixed) allFixed.add(fv);
    if (effectiveFixed.length === 0) unpatchedIds.push(v.id);
    return {
      id: v.id,
      aliases: v.aliases ?? [],
      summary: v.summary ?? null,
      database_severity: v.database_specific?.severity ?? null,
      fixed_versions: effectiveFixed,
    };
  });

  const sortedFixed = sortVersions([...allFixed]);
  const recommendedUpgrade = sortedFixed.length > 0 ? sortedFixed[sortedFixed.length - 1] : null;
  const targetLabel = version ? `${ecosystem}/${pkgName}@${version}` : `${ecosystem}/${pkgName}`;

  let summary: string;
  if (vulns.length === 0) {
    summary = `No known vulnerabilities found for ${targetLabel}. No upgrade required based on OSV.dev.`;
  } else if (recommendedUpgrade) {
    const unpatchedNote = unpatchedIds.length > 0 ? ` (${unpatchedIds.length} advisory has no listed fix yet)` : '';
    summary = `Found ${vulns.length} vulnerabilit${vulns.length === 1 ? 'y' : 'ies'} for ${targetLabel}. Highest listed fixed version is ${recommendedUpgrade}${unpatchedNote}.`;
  } else {
    summary = `Found ${vulns.length} vulnerabilit${vulns.length === 1 ? 'y' : 'ies'} for ${targetLabel}, but none list a fixed version in OSV.dev.`;
  }

  return {
    summary,
    source: 'OSV.dev API v1',
    query: { ecosystem, package: pkgName, version: version ?? null },
    vulnerability_count: vulns.length,
    recommended_upgrade_target: recommendedUpgrade,
    all_fixed_versions: sortedFixed,
    unpatched_advisory_ids: unpatchedIds,
    advisories: advisoryFixes,
  };
}
