#!/usr/bin/env node
// Checks for hosts that stopped emitting Open-Shepherd heartbeat events (rule 109100 / SessionStart).
// Supports live Wazuh Indexer (OpenSearch) queries or offline `--fixture <path>` JSON for testing.

import fs from 'node:fs';
import path from 'node:path';

function parseArgs(argv) {
  const opts = {
    indexerUrl: process.env.WAZUH_INDEXER_URL || '',
    user: process.env.WAZUH_INDEXER_USER || '',
    pass: process.env.WAZUH_INDEXER_PASS || '',
    hours: Number(process.env.HEARTBEAT_HOURS || 24),
    lookbackDays: 7,
    hostsFile: '',
    fixture: '',
    indexPattern: 'wazuh-alerts-*',
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--indexer-url' && argv[i + 1]) opts.indexerUrl = argv[++i];
    else if (arg === '--hours' && argv[i + 1]) opts.hours = Number(argv[++i]);
    else if (arg === '--lookback-days' && argv[i + 1]) opts.lookbackDays = Number(argv[++i]);
    else if (arg === '--hosts' && argv[i + 1]) opts.hostsFile = argv[++i];
    else if (arg === '--fixture' && argv[i + 1]) opts.fixture = argv[++i];
    else if (arg === '--index' && argv[i + 1]) opts.indexPattern = argv[++i];
  }
  return opts;
}

function loadExpectedHosts(hostsFile) {
  if (!hostsFile) return null;
  const lines = fs
    .readFileSync(hostsFile, 'utf8')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'));
  return new Set(lines);
}

async function queryIndexer(opts, gteExpr) {
  const url = `${opts.indexerUrl.replace(/\/+$/, '')}/${opts.indexPattern}/_search`;
  const headers = { 'Content-Type': 'application/json' };
  if (opts.user) {
    headers.Authorization = `Basic ${Buffer.from(`${opts.user}:${opts.pass}`).toString('base64')}`;
  }
  const body = {
    size: 0,
    query: {
      bool: {
        filter: [
          { range: { timestamp: { gte: gteExpr } } },
          { terms: { 'rule.id': ['109100', '109101'] } },
        ],
      },
    },
    aggs: {
      hosts: {
        terms: { field: 'agent.name', size: 10000 },
        aggs: {
          last_seen: { max: { field: 'timestamp' } },
        },
      },
    },
  };

  const res = await fetch(url, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(10000),
  });
  if (!res.ok) {
    throw new Error(`Indexer query failed (${res.status} ${res.statusText})`);
  }
  const json = await res.json();
  return json.aggregations?.hosts?.buckets || [];
}

function evaluateBuckets(expectedMap, recentBuckets, nowMs, thresholdHours) {
  const recentMap = new Map();
  for (const b of recentBuckets) {
    const ts = b.last_seen?.value ?? (b.last_seen?.value_as_string ? Date.parse(b.last_seen.value_as_string) : null);
    recentMap.set(b.key, ts);
  }

  const cutoffMs = nowMs - thresholdHours * 3600 * 1000;
  const missing = [];

  for (const [host, lastSeenMs] of expectedMap.entries()) {
    const recentTs = recentMap.get(host);
    if (!recentTs || recentTs < cutoffMs) {
      missing.push({
        event_type: 'MissingHeartbeatAlert',
        host,
        last_seen: lastSeenMs ? new Date(lastSeenMs).toISOString() : null,
        threshold_hours: thresholdHours,
      });
    }
  }
  return missing;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (!Number.isFinite(opts.hours) || opts.hours <= 0) {
    console.error('Invalid --hours value');
    process.exit(1);
  }

  if (opts.fixture) {
    const data = JSON.parse(fs.readFileSync(path.resolve(opts.fixture), 'utf8'));
    const nowMs = data.now ? Date.parse(data.now) : Date.now();
    const expectedMap = new Map();
    for (const h of data.expected_hosts || []) {
      expectedMap.set(typeof h === 'string' ? h : h.key, typeof h === 'string' ? null : h.last_seen ?? null);
    }
    const missing = evaluateBuckets(expectedMap, data.recent_buckets || [], nowMs, opts.hours);
    for (const alert of missing) {
      console.log(JSON.stringify(alert));
    }
    if (missing.length > 0) {
      process.exit(2);
    }
    console.log(JSON.stringify({ status: 'ok', checked_hosts: expectedMap.size, missing_count: 0 }));
    return;
  }

  if (!opts.indexerUrl) {
    console.error('Provide --indexer-url (or WAZUH_INDEXER_URL) or --fixture <file.json>');
    process.exit(1);
  }

  const explicitHosts = loadExpectedHosts(opts.hostsFile);
  const expectedMap = new Map();
  if (explicitHosts) {
    for (const h of explicitHosts) expectedMap.set(h, null);
  } else {
    const baseline = await queryIndexer(opts, `now-${opts.lookbackDays}d/d`);
    for (const b of baseline) {
      expectedMap.set(b.key, b.last_seen?.value ?? null);
    }
  }

  const recent = await queryIndexer(opts, `now-${opts.hours}h`);
  const missing = evaluateBuckets(expectedMap, recent, Date.now(), opts.hours);
  for (const alert of missing) {
    console.log(JSON.stringify(alert));
  }
  if (missing.length > 0) {
    process.exit(2);
  }
  console.log(JSON.stringify({ status: 'ok', checked_hosts: expectedMap.size, missing_count: 0 }));
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
