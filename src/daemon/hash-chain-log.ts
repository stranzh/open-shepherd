/**
 * Lock-protected SHA-256 hash-chained JSONL append and verification.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

// Bind unpatched fs calls at load time so hash-chain logging never re-enters VS Code fs hooks
const rawMkdirSync = fs.mkdirSync.bind(fs);
const rawOpenSync = fs.openSync.bind(fs);
const rawWriteFileSync = fs.writeFileSync.bind(fs);
const rawCloseSync = fs.closeSync.bind(fs);
const rawStatSync = fs.statSync.bind(fs);
const rawRenameSync = fs.renameSync.bind(fs);
const rawUnlinkSync = fs.unlinkSync.bind(fs);
const rawExistsSync = fs.existsSync.bind(fs);
const rawReadSync = fs.readSync.bind(fs);
const rawAppendFileSync = fs.appendFileSync.bind(fs);
const rawReadFileSync = fs.readFileSync.bind(fs);

const GENESIS_PREV_SHA256 = '0'.repeat(64);
const LOCK_TIMEOUT_MS = 1500;
const LOCK_STALE_MS = 2000;
const TAIL_READ_BYTES = 128 * 1024;

function acquireLockSync(lockPath: string): boolean {
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  while (Date.now() < deadline) {
    try {
      const fd = rawOpenSync(lockPath, 'wx', 0o600);
      rawWriteFileSync(fd, String(process.pid), 'utf8');
      rawCloseSync(fd);
      return true;
    } catch (err: unknown) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== 'EEXIST') {
        return false;
      }
      try {
        const st = rawStatSync(lockPath);
        if (Date.now() - st.mtimeMs > LOCK_STALE_MS) {
          // Atomic stale-lock claim via renameSync so two processes cannot both unlink and race
          const staleClaim = `${lockPath}.stale.${process.pid}.${Date.now()}`;
          try {
            rawRenameSync(lockPath, staleClaim);
            rawUnlinkSync(staleClaim);
          } catch {
            // Another process claimed the stale lock
          }
          continue;
        }
      } catch {
        continue;
      }
      const pauseUntil = Date.now() + 5;
      while (Date.now() < pauseUntil) {
        // brief spin wait
      }
    }
  }
  return false;
}

function readLastLine(targetLogPath: string): string | null {
  if (!rawExistsSync(targetLogPath)) {
    return null;
  }
  const st = rawStatSync(targetLogPath);
  if (st.size === 0) {
    return null;
  }
  const fd = rawOpenSync(targetLogPath, 'r');
  try {
    // Expand backward until we find a newline before the last non-empty line (handles lines > 128 KB)
    let windowSize = Math.min(st.size, TAIL_READ_BYTES);
    while (true) {
      const start = Math.max(0, st.size - windowSize);
      const length = st.size - start;
      const buf = Buffer.alloc(length);
      rawReadSync(fd, buf, 0, length, start);
      const text = buf.toString('utf8');
      const trimmedEnd = text.replace(/\r?\n+$/, '');
      if (!trimmedEnd) {
        return null;
      }
      const lastNl = trimmedEnd.lastIndexOf('\n');
      if (lastNl !== -1 || start === 0) {
        return lastNl === -1 ? trimmedEnd : trimmedEnd.slice(lastNl + 1);
      }
      windowSize = Math.min(st.size, windowSize * 2);
    }
  } finally {
    rawCloseSync(fd);
  }
}

function readLastChainState(targetLogPath: string): { seq: number; prevSha256: string } {
  const lastLine = readLastLine(targetLogPath);
  if (!lastLine) {
    return { seq: 1, prevSha256: GENESIS_PREV_SHA256 };
  }
  const prevSha256 = crypto.createHash('sha256').update(lastLine, 'utf8').digest('hex');
  let nextSeq = 1;
  try {
    const parsed = JSON.parse(lastLine) as { seq?: unknown };
    if (parsed && typeof parsed.seq === 'number' && Number.isFinite(parsed.seq)) {
      nextSeq = parsed.seq + 1;
    }
  } catch {
    // Restart seq at 1 if tail line is unparseable
  }
  return { seq: nextSeq, prevSha256 };
}

export function appendChainedEvent<T extends Record<string, unknown>>(targetLogPath: string, event: T): T {
  rawMkdirSync(path.dirname(targetLogPath), { recursive: true, mode: 0o700 });
  const lockPath = `${targetLogPath}.lock`;
  const locked = acquireLockSync(lockPath);
  if (!locked) {
    throw new Error(`Timed out acquiring hash-chain lock for ${targetLogPath}`);
  }
  const copy: Record<string, unknown> = { ...event };
  try {
    const chain = readLastChainState(targetLogPath);
    copy.seq = chain.seq;
    copy.prev_sha256 = chain.prevSha256;
    rawAppendFileSync(targetLogPath, JSON.stringify(copy) + '\n', { encoding: 'utf8', mode: 0o600 });
  } finally {
    try {
      rawUnlinkSync(lockPath);
    } catch {
      // Ignore lock cleanup failure
    }
  }
  return copy as T;
}

export function verifyHashChain(targetLogPath: string): { valid: boolean; count: number; brokenAtSeq?: number } {
  if (!rawExistsSync(targetLogPath)) {
    return { valid: true, count: 0 };
  }
  const lines = rawReadFileSync(targetLogPath, 'utf8')
    .split(/\r?\n/)
    .filter((l) => l.trim().length > 0);

  let expectedPrev = GENESIS_PREV_SHA256;
  let expectedSeq = 1;
  for (const line of lines) {
    let parsed: { seq?: unknown; prev_sha256?: unknown };
    try {
      parsed = JSON.parse(line) as { seq?: unknown; prev_sha256?: unknown };
    } catch {
      return { valid: false, count: lines.length, brokenAtSeq: expectedSeq };
    }
    if (parsed.seq !== expectedSeq || parsed.prev_sha256 !== expectedPrev) {
      return { valid: false, count: lines.length, brokenAtSeq: expectedSeq };
    }
    expectedPrev = crypto.createHash('sha256').update(line, 'utf8').digest('hex');
    expectedSeq++;
  }
  return { valid: true, count: lines.length };
}
