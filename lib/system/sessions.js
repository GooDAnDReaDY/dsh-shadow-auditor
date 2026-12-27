import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import zlib from 'node:zlib';
import child_process from 'node:child_process';
import { maskSecret } from '../guards/secrets.js';
import { isPlaceholder } from './placeholders.js';
import { CONFIG_SECRET_PATTERNS } from './config.js';

export function checkSessionsSensitive(options = {}) {
  const startTime = performance.now();
  const sessionsDir = options.sessionsDir || path.join(os.homedir(), '.dsh', 'sessions-archive');
  const sampleLimit = options.sampleLimit || 30;
  const maxBytes = (options.maxFileSizeMb || 10) * 1024 * 1024;
  const findings = [];
  let filesInspected = 0;

  if (!fs.existsSync(sessionsDir)) {
    return {
      filesInspected: 0,
      findings: [],
      sessionsDir,
      durationMs: Math.round(performance.now() - startTime)
    };
  }

  function readDecompressed(filePath) {
    const ext = path.extname(filePath).toLowerCase();
    const stat = fs.statSync(filePath);
    if (stat.size > maxBytes) return null;

    if (ext === '.gz') {
      const buf = fs.readFileSync(filePath);
      return zlib.gunzipSync(buf).toString('utf8');
    } else if (ext === '.zst') {
      // Attempt decompress via child_process spawn of zstd if available
      try {
        const out = child_process.spawnSync('zstd', ['-d', '-c', filePath], {
          maxBuffer: maxBytes,
          timeout: 2000
        });
        if (out.status === 0 && out.stdout) {
          return out.stdout.toString('utf8');
        }
      } catch {
        return null;
      }
      return null;
    } else if (['.json', '.jsonl', '.txt', '.log'].includes(ext)) {
      return fs.readFileSync(filePath, 'utf8');
    }
    return null;
  }

  function scanFolder(dir, depth = 0) {
    if (depth > 4 || filesInspected >= 100 || findings.length >= sampleLimit) return;
    let list = [];
    try {
      list = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const item of list) {
      if (findings.length >= sampleLimit) break;
      const full = path.join(dir, item.name);

      if (item.isDirectory()) {
        scanFolder(full, depth + 1);
      } else if (item.isFile()) {
        filesInspected++;
        try {
          const text = readDecompressed(full);
          if (!text) continue;

          const lines = text.split('\n');
          for (let i = 0; i < lines.length; i++) {
            if (findings.length >= sampleLimit) break;
            const line = lines[i];
            if (!line.trim()) continue;

            for (const pat of CONFIG_SECRET_PATTERNS) {
              pat.regex.lastIndex = 0;
              let m;
              let found = false;
              while ((m = pat.regex.exec(line)) !== null) {
                const raw = m[1] || m[0];
                if (isPlaceholder(raw)) continue;

                findings.push({
                  sessionFile: full,
                  line: i + 1,
                  ruleId: pat.ruleId,
                  severity: pat.severity,
                  maskedValue: maskSecret(raw)
                });
                found = true;
                break;
              }
              if (found) break;
            }
          }
        } catch (err) { if (err) { /* best-effort */ }
          // Fail-safe per file
        }
      }
    }
  }

  scanFolder(sessionsDir);

  return {
    filesInspected,
    findings,
    sessionsDir,
    durationMs: Math.round(performance.now() - startTime)
  };
}

/**
 * Runs host security audit across requested scopes (#87, #89, #90, #91, #92, #93).
 * Scopes: 'config', 'plugins', 'paths', 'network', 'env', 'permissions', 'supply_chain', 'sessions' or 'all'.
 * @param {object} [options]
 * @param {string[]} [options.scopes]
 * @param {number} [options.sampleLimit]
 * @param {string} [options.baseDir]
 * @returns {Promise<object>}
 */

/**
 * Verifies plugin sources and patch integrity in cordis.patch.yml and manifests (#94).
 * Warns on unauthorized scopes, external archive URLs, or untrusted file paths.
 * @param {object} [options]
 * @param {string} [options.baseDir]
 * @param {string[]} [options.allowedScopes]
 * @returns {object}
 */
