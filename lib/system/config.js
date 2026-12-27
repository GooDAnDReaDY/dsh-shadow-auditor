import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import zlib from 'node:zlib';
import child_process from 'node:child_process';
import { maskSecret } from '../guards/secrets.js';
import { isPlaceholder } from './placeholders.js';

export const CONFIG_SECRET_PATTERNS = [
  { ruleId: 'CONF-API-KEY', regex: /\b(sk-(?:proj-|ant-|live-)?[a-zA-Z0-9_-]{20,})\b/g, severity: 'critical' },
  { ruleId: 'CONF-AWS-KEY', regex: /\b(AKIA[0-9A-Z]{16})\b/g, severity: 'critical' },
  { ruleId: 'CONF-GH-TOKEN', regex: /\b(gh[pousr]_[A-Za-z0-9_]{30,})\b/g, severity: 'critical' },
  { ruleId: 'CONF-SLACK-TOKEN', regex: /\b(xox[baprs]-[0-9a-zA-Z]{10,48})\b/g, severity: 'high' },
  { ruleId: 'CONF-PRIVATE-KEY', regex: /(-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)/g, severity: 'critical' },
  { ruleId: 'CONF-GENERIC-SECRET', regex: /(?:api[_-]?key|secret|password|passwd|token|auth[_-]?token)\s*[:=]\s*["']?([A-Za-z0-9+/=_\-@#$%^&!~]{16,})["']?/gi, severity: 'high' }
];

/**
 * Scans DSH configuration files for open secrets (#88).
 * Recursively inspects YAML/JSON/env files, skipping placeholders and masking findings.
 * @param {object} [options]
 * @param {string} [options.baseDir]
 * @param {number} [options.sampleLimit]
 * @param {number} [options.maxFiles]
 * @returns {object}
 */
export function checkConfigSecrets(options = {}) {
  const baseDir = options.baseDir || process.env.DSH_HOME || path.join(os.homedir(), '.dsh');
  const sampleLimit = options.sampleLimit || 50;
  const maxFiles = options.maxFiles || 200;
  const findings = [];
  let filesScanned = 0;
  const startTime = performance.now();

  function scanDir(dir, depth = 0) {
    if (depth > 4 || filesScanned >= maxFiles) return;
    if (!fs.existsSync(dir)) return;

    let entries = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (filesScanned >= maxFiles || findings.length >= sampleLimit) break;
      const fullPath = path.join(dir, entry.name);

      if (entry.isDirectory()) {
        if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === 'logs' || entry.name === 'cache') {
          continue;
        }
        scanDir(fullPath, depth + 1);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        const base = entry.name.toLowerCase();
        if (['.yml', '.yaml', '.json', '.env', '.toml'].includes(ext) || base.startsWith('.env')) {
          scanFile(fullPath);
        }
      }
    }
  }

  function scanFile(filePath) {
    filesScanned++;
    try {
      const content = fs.readFileSync(filePath, 'utf8');
      const lines = content.split('\n');

      for (let i = 0; i < lines.length; i++) {
        if (findings.length >= sampleLimit) break;
        const line = lines[i];
        if (!line.trim() || line.trim().startsWith('#') || line.trim().startsWith('//')) {
          continue;
        }

        let lineMatched = false;
        for (const pat of CONFIG_SECRET_PATTERNS) {
          pat.regex.lastIndex = 0;
          let match;
          while ((match = pat.regex.exec(line)) !== null) {
            const raw = match[1] || match[0];
            if (isPlaceholder(raw)) continue;

            findings.push({
              ruleId: pat.ruleId,
              severity: pat.severity,
              file: filePath,
              line: i + 1,
              maskedValue: maskSecret(raw),
              sample: line.replace(raw, maskSecret(raw)).trim().slice(0, 100)
            });
            lineMatched = true;
            break;
          }
          if (lineMatched) break;
        }
      }
    } catch (err) { if (err) { /* best-effort */ }
      // Fail-safe: silently continue scanning other files
    }
  }

  scanDir(baseDir);

  return {
    findings,
    filesScanned,
    baseDir,
    durationMs: Math.round(performance.now() - startTime)
  };
}

/**
 * Checks POSIX file permissions on audit logs, configs, and socket paths (#89).
 * Warns if permissions exceed 0700 for directories or 0600 for files.
 * Returns safe no-op on Windows.
 * @param {object} [options]
 * @param {string} [options.baseDir]
 * @returns {object}
 */
export function checkConfigPermissions(options = {}) {
  const startTime = performance.now();
  const findings = [];
  const isWindows = process.platform === 'win32';

  if (isWindows) {
    return {
      platform: 'win32',
      skipped: true,
      findings: [],
      durationMs: Math.round(performance.now() - startTime)
    };
  }

  const baseDir = options.baseDir || process.env.DSH_HOME || path.join(os.homedir(), '.dsh');
  const checkTargets = [
    { targetPath: path.join(baseDir, 'shadow-auditor'), isDir: true, maxMode: 0o700, desc: 'Audit log directory' },
    { targetPath: path.join(baseDir, 'secrets'), isDir: true, maxMode: 0o700, desc: 'Secrets directory' },
    { targetPath: path.join(baseDir, 'cordis.yml'), isDir: false, maxMode: 0o600, desc: 'Core config file' },
    { targetPath: path.join(baseDir, 'dsh.sock'), isDir: false, maxMode: 0o600, desc: 'DSH UNIX socket' }
  ];

  if (options.extraTargets && Array.isArray(options.extraTargets)) {
    checkTargets.push(...options.extraTargets);
  }

  for (const item of checkTargets) {
    if (!fs.existsSync(item.targetPath)) continue;
    try {
      const stat = fs.statSync(item.targetPath);
      const perm = stat.mode & 0o777;
      const groupOrOtherBits = perm & (item.isDir ? 0o077 : 0o077);

      if (groupOrOtherBits !== 0) {
        findings.push({
          path: item.targetPath,
          description: item.desc,
          currentMode: '0' + perm.toString(8),
          expectedMode: '0' + item.maxMode.toString(8),
          severity: (perm & 0o007) !== 0 ? 'high' : 'medium',
          warning: `Insecure file permissions 0${perm.toString(8)} (exceeds 0${item.maxMode.toString(8)})`
        });
      }
    } catch (err) { if (err) { /* best-effort */ }
      // Ignore stat failures
    }
  }

  return {
    platform: process.platform,
    skipped: false,
    findings,
    durationMs: Math.round(performance.now() - startTime)
  };
}

/**
 * Audits process environment variables for leaked credentials (#90).
 * Inspects process.env keys and values, masking raw secrets.
 * @param {object} [options]
 * @param {object} [options.env]
 * @param {number} [options.sampleLimit]
 * @returns {object}
 */
