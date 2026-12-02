export interface FetchOpts {
  method?: 'GET' | 'POST';
  body?: string;
  timeoutMs?: number;
  cacheTtl?: number;
  accept?: string;
}

export type FetchText = (url: string, opts?: FetchOpts) => Promise<string>;

export interface OsvRangeEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
  limit?: string;
}

export interface OsvRange {
  type?: string;
  repo?: string;
  events?: OsvRangeEvent[];
}

export interface OsvPackageRef {
  name?: string;
  ecosystem?: string;
  purl?: string;
}

export interface OsvAffected {
  package?: OsvPackageRef;
  ranges?: OsvRange[];
  versions?: string[];
  ecosystem_specific?: Record<string, unknown>;
  database_specific?: Record<string, unknown>;
}

export interface OsvSeverity {
  type?: string;
  score?: string;
}

export interface OsvReference {
  type?: string;
  url?: string;
}

export interface OsvVuln {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  modified?: string;
  published?: string;
  withdrawn?: string;
  severity?: OsvSeverity[];
  affected?: OsvAffected[];
  references?: OsvReference[];
  database_specific?: {
    severity?: string;
    cwe_ids?: string[];
    github_reviewed?: boolean;
    [key: string]: unknown;
  };
}

export interface OsvQueryResponse {
  vulns?: OsvVuln[];
  next_page_token?: string;
}

export interface OsvBatchResultItem {
  vulns?: Array<{ id: string; modified?: string }>;
  next_page_token?: string;
}

export interface OsvBatchResponse {
  results?: OsvBatchResultItem[];
}
