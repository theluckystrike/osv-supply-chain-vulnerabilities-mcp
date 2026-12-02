// Fetcher with clear User-Agent, hard timeout, one retry on 5xx/429/network error, and Node in-memory TTL cache.
import type { FetchOpts, FetchText } from './types.js';

export const USER_AGENT = 'McpStamp-OsvSupplyChain/1.0 (support@zovo.one)';

const cache = new Map<string, { at: number; ttl: number; body: string }>();
const MAX_ENTRIES = 200;

export async function fetchOnce(url: string, opts: FetchOpts = {}, init: RequestInit = {}): Promise<string> {
  const ac = new AbortController();
  const ms = opts.timeoutMs ?? 15000;
  const timer = setTimeout(() => ac.abort(), ms);
  const method = opts.method ?? 'GET';
  const headers: Record<string, string> = {
    'User-Agent': USER_AGENT,
    Accept: opts.accept ?? 'application/json,text/plain,*/*',
  };
  if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  try {
    const res = await fetch(url, {
      ...init,
      method,
      body: opts.body,
      redirect: 'follow',
      signal: ac.signal,
      headers,
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const body = await res.text();
    if (/^\s*<!DOCTYPE html/i.test(body) && !/html/.test(opts.accept ?? '')) {
      throw new Error('upstream returned an HTML error page');
    }
    return body;
  } catch (e) {
    if ((e as Error).name === 'AbortError') throw new Error(`no answer within ${Math.round(ms / 1000)} s`);
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchWithRetry(url: string, opts: FetchOpts = {}, init: RequestInit = {}): Promise<string> {
  try {
    return await fetchOnce(url, opts, init);
  } catch (e) {
    const msg = (e as Error).message;
    // Do not retry client errors except 429 Too Many Requests
    if (/HTTP 4\d\d/.test(msg) && !/HTTP 429/.test(msg)) throw e;
    await new Promise((r) => setTimeout(r, 800));
    return fetchOnce(url, opts, init);
  }
}

export const fetchTextNode: FetchText = async (url, opts = {}) => {
  const key = `${opts.method ?? 'GET'}:${url}:${opts.body ?? ''}`;
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < hit.ttl * 1000) return hit.body;
  const body = await fetchWithRetry(url, opts);
  if (cache.size >= MAX_ENTRIES) cache.delete(cache.keys().next().value as string);
  cache.set(key, { at: Date.now(), ttl: opts.cacheTtl ?? 300, body });
  return body;
};
