/**
 * @file paths.js
 * Realpath containment, sensitive paths, and protected-prefix policy (#245).
 */

import { CRED_RE, DEFAULT_CREDENTIAL_FILES } from './patterns.js';
import { getSafeRegExp } from './regex-safety.js';
import path from 'node:path';
import os from 'node:os';
import { realpathSync } from 'node:fs';

export function realpathSafe(p) {
  if (!p || typeof p !== 'string') return '';
  try {
    return realpathSync(p);
  } catch {
    let rest = '';
    let cur = path.resolve(p);
    for (;;) {
      try {
        const real = realpathSync(cur);
        return rest ? path.join(real, rest) : real;
      } catch (err) { if (err) { /* best-effort */ }
        // continue walking up ancestors
      }
      const next = path.dirname(cur);
      if (next === cur) {
        return path.resolve(p);
      }
      rest = rest ? path.join(path.basename(cur), rest) : path.basename(cur);
      cur = next;
    }
  }
}

/**
 * Checks whether target path (after realpathSafe symlink resolution)
 * resides within any of the specified trust roots (#221).
 * @param {string} p
 * @param {string[]|string} roots
 * @param {string} [base]
 * @returns {boolean}
 */
export function isInsideTrusted(p, roots, base) {
  if (!p || typeof p !== 'string') return false;
  const abs = base ? path.resolve(base, p) : path.resolve(p);
  const rp = realpathSafe(abs);
  const rootList = Array.isArray(roots) ? roots : [roots];
  return rootList.some((root) => {
    if (!root) return false;
    const rRoot = realpathSafe(root);
    return rp === rRoot || rp.startsWith(rRoot.endsWith(path.sep) ? rRoot : rRoot + path.sep);
  });
}


export function resolveEnvToken(token) {
  if (typeof token !== 'string') return '';
  let str = token.trim().replace(/^['"]|['"]$/g, '');
  if (!str) return '';

  const home = os.homedir();
  const temp = os.tmpdir();
  const root = path.parse(home).root || (process.platform === 'win32' ? 'C:\\' : '/');
  const windir = process.env.SystemRoot || process.env.windir || (process.platform === 'win32' ? path.join(root, 'Windows') : '/');

  const envMap = {
    home,
    userprofile: home,
    temp,
    tmp: temp,
    appdata: process.env.APPDATA || path.join(home, 'AppData', 'Roaming'),
    localappdata: process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local'),
    windir,
    systemroot: windir,
    systemdrive: process.env.SystemDrive || root,
  };

  if (str === '~') return home;
  if (str.startsWith('~/') || str.startsWith('~\\')) {
    str = path.join(home, str.slice(2));
  }

  // 1. $env:VAR (PowerShell)
  str = str.replace(/\$env:([a-zA-Z_][a-zA-Z0-9_]*)/gi, (full, name) => {
    const k = name.toLowerCase();
    if (envMap[k]) return envMap[k];
    if (process.env[name]) return process.env[name];
    return full;
  });

  // 2. %VAR% (Windows cmd)
  str = str.replace(/%([a-zA-Z_][a-zA-Z0-9_]*)%/gi, (full, name) => {
    const k = name.toLowerCase();
    if (envMap[k]) return envMap[k];
    if (process.env[name]) return process.env[name];
    return full;
  });

  // 3. ${VAR} and $VAR (POSIX)
  str = str.replace(/\$\{([a-zA-Z_][a-zA-Z0-9_]*)\}/g, (full, name) => {
    const k = name.toLowerCase();
    if (envMap[k]) return envMap[k];
    if (process.env[name]) return process.env[name];
    return full;
  });
  str = str.replace(/\$([a-zA-Z_][a-zA-Z0-9_]*)/g, (full, name) => {
    const k = name.toLowerCase();
    if (envMap[k]) return envMap[k];
    if (process.env[name]) return process.env[name];
    return full;
  });

  if (process.platform !== 'win32') {
    str = str.replace(/\\/g, '/');
  }

  return str;
}

export function isSensitivePath(targetPath, customPatterns = [], logger = null) {
  if (!targetPath || typeof targetPath !== 'string') return false;
  const real = realpathSafe(targetPath);
  const normalized = targetPath.replace(/\\/g, '/');
  const realNormalized = real ? real.replace(/\\/g, '/') : normalized;
  const basename = normalized.split('/').pop() || '';
  const realBasename = realNormalized.split('/').pop() || '';

  // Check default credential files
  for (const f of DEFAULT_CREDENTIAL_FILES) {
    if (basename === f || normalized.endsWith('/' + f)) return true;
    if (realBasename === f || realNormalized.endsWith('/' + f)) return true;
  }
  if (CRED_RE.test(normalized) || CRED_RE.test(realNormalized)) return true;

  // Check custom sensitive patterns (wildcards or regex strings)
  const patterns = Array.isArray(customPatterns) ? customPatterns : (typeof customPatterns === 'string' ? customPatterns.split(/\r?\n/) : []);
  for (const p of patterns) {
    const trimmed = String(p || '').trim();
    if (!trimmed) continue;
    try {
      if (trimmed.includes('*')) {
        const regexStr = '^' + trimmed.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$';
        const re = getSafeRegExp(regexStr, 'i', logger, 'sensitive-path pattern');
        if (re && (re.test(basename) || re.test(normalized) || re.test(realBasename) || re.test(realNormalized))) return true;
      } else {
        const re = getSafeRegExp(trimmed, 'i', logger, 'sensitive-path pattern');
        if (re && (re.test(normalized) || re.test(realNormalized))) return true;
      }
    } catch (err) {
      logger?.debug?.('[shadow-auditor] Ignoring invalid sensitive-path pattern (error type: ' + (err?.name || 'Error') + ').');
    }
  }
  return false;
}


export function resolvePathToken(token) {
  return resolveEnvToken(token);
}

export function getProtectedPrefixes() {
  const home = os.homedir();
  const temp = os.tmpdir();
  const prefixes = [
    path.join(home, '.dsh'),
    path.join(home, '.claude'),
    path.join(home, '.ssh'),
    path.join(home, 'AppData', 'Roaming', 'PowerShell'),
    path.join(home, 'Documents', 'WindowsPowerShell'),
    path.join(temp, 'dsh-subprocess-'),
    '/etc',
    '/usr',
    '/boot',
    '/sys',
    '/proc',
    '/dev',
    '/var',
    '/bin',
    '/sbin'
  ];
  const root = path.parse(home).root;
  if (root) {
    prefixes.push(path.join(root, 'Windows'), path.join(root, 'Program Files'), path.join(root, 'Program Files (x86)'));
  }
  return prefixes;
}

export function isProtectedPrefix(targetPath) {
  if (!targetPath || typeof targetPath !== 'string') return { protected: false };
  const normTarget = targetPath.replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
  const prefixes = getProtectedPrefixes();

  for (const prefix of prefixes) {
    const normPrefix = prefix.replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
    const matches = prefix.endsWith('-')
      ? normTarget.startsWith(normPrefix)
      : (normTarget === normPrefix || normTarget.startsWith(normPrefix + '/'));
    if (matches) {
      return { protected: true, prefix };
    }
  }
  return { protected: false };
}

export function isTargetOutsideWorkspace(target, workspaceDir) {
  const normWs = workspaceDir.replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
  let normTarget = target.replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();

  if (normTarget === '/' || normTarget === '~' || normTarget === '$home' || /^[a-z]:\/?$/.test(normTarget)) {
    return { outside: true, isRoot: true };
  }

  const isAbs = normTarget.startsWith('/') || /^[a-z]:\//.test(normTarget);
  let resolved;
  if (isAbs) {
    resolved = normTarget;
  } else {
    resolved = path.posix.resolve(normWs, normTarget);
  }

  if (resolved === normWs) {
    return { outside: true, isRoot: true };
  }

  const expectedPrefix = normWs + '/';
  if (!resolved.startsWith(expectedPrefix)) {
    return { outside: true, isRoot: false };
  }

  // Cross-verify with realpathSafe against symlinked traversals (#221)
  const realTarget = realpathSafe(resolved).replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
  const realWs = realpathSafe(workspaceDir).replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
  const expectedRealPrefix = realWs + '/';
  if (!realTarget.startsWith(expectedRealPrefix) && realTarget !== realWs) {
    return { outside: true, isRoot: false };
  }

  return { outside: false, isRoot: false };
}

export function isDryRunCommand(command) {
  if (typeof command !== 'string' || !command.trim()) return false;
  // 1. PowerShell dry-run / confirmation markers (-WhatIf, -Confirm, -WhatIf:$true, etc.)
  if (/(?:^|\s)-(?:WhatIf|Confirm)(?::\$?(?:true|1))?\b/i.test(command)) {
    return true;
  }
  // 2. Generic GNU / CLI dry-run flag
  if (/(?:^|\s)--dry-run\b/i.test(command)) {
    return true;
  }
  // 3. Git clean dry-run (-n, -ndx, -fdn, --dry-run)
  if (/\bgit\s+clean\b/i.test(command)) {
    if (/(?:^|\s)-[a-zA-Z]*n[a-zA-Z]*\b/.test(command)) {
      return true;
    }
  }
  return false;
}

export function extractDryRunFlag(command) {
  if (typeof command !== 'string') return '';
  const pw = command.match(/(?:^|\s)(-(?:WhatIf|Confirm)(?::\$?(?:true|1))?)\b/i);
  if (pw) return pw[1].trim();
  const dr = command.match(/(?:^|\s)(--dry-run)\b/i);
  if (dr) return dr[1].trim();
  if (/\bgit\s+clean\b/i.test(command)) {
    const gc = command.match(/(?:^|\s)(-[a-zA-Z]*n[a-zA-Z]*)\b/);
    if (gc) return gc[1].trim();
  }
  return '';
}

