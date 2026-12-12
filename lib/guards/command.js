import path from 'node:path';
import os from 'node:os';
import { realpathSync } from 'node:fs';

import {
  DEFAULT_CREDENTIAL_FILES, DEFAULT_CRED_PATTERNS, CRED_RE, UPLOAD_FLAGS,
  PIPE_EXFIL, REDIRECT_EXFIL, TRANSFER_EXFIL, SHELL_AUTOSTART_ESCAPE,
  DANGEROUS_PATTERNS, MACHINE_LEAVING_SHAPES, DESTRUCTIVE_CMD_PATTERNS,
} from './command/patterns.js';
import { looksMachineLeaving, findMachineLeaving } from './command/machine-leaving.js';
import { getSafeRegExp } from './command/regex-safety.js';
import { normalizeForScan } from './command/normalize.js';
import { detectUrlCredentials, inspectBase64Payloads } from './command/url-creds.js';
import {
  realpathSafe, isInsideTrusted, isSensitivePath, resolveEnvToken, resolvePathToken, getProtectedPrefixes,
  isProtectedPrefix, isTargetOutsideWorkspace, isDryRunCommand, extractDryRunFlag,
} from './command/paths.js';

export {
  DEFAULT_CREDENTIAL_FILES, DANGEROUS_PATTERNS, MACHINE_LEAVING_SHAPES, looksMachineLeaving,
  findMachineLeaving, realpathSafe, isInsideTrusted, normalizeForScan, detectUrlCredentials,
  inspectBase64Payloads, resolveEnvToken, isSensitivePath, getProtectedPrefixes, isProtectedPrefix,
  isDryRunCommand, extractDryRunFlag,
};

function checkExfiltration(command, customCredRegex) {
  const credRe = customCredRegex || CRED_RE;

  // 1. Upload/payload flags in curl/wget: -d @.env, -F file=@id_rsa, --post-file=id_rsa
  UPLOAD_FLAGS.lastIndex = 0;
  let m;
  while ((m = UPLOAD_FLAGS.exec(command)) !== null) {
    const target = m[1];
    if (credRe.test(target)) {
      return {
        id: 'network-exfiltration',
        label: `network secret exfiltration (${m[0].slice(0, 50)})`,
        match: m[0].slice(0, 160)
      };
    }
  }

  // 2. Piping file content into network tools: cat .env | curl
  const pipeHit = PIPE_EXFIL.exec(command);
  if (pipeHit && credRe.test(pipeHit[1])) {
    return {
      id: 'network-exfiltration',
      label: `piped network secret exfiltration (${pipeHit[0].slice(0, 50)})`,
      match: pipeHit[0].slice(0, 160)
    };
  }

  // 3. Input redirection: curl ... < .env
  const redirectHit = REDIRECT_EXFIL.exec(command);
  if (redirectHit && credRe.test(redirectHit[1])) {
    return {
      id: 'network-exfiltration',
      label: `redirected network secret exfiltration (${redirectHit[0].slice(0, 50)})`,
      match: redirectHit[0].slice(0, 160)
    };
  }

  // 4. Direct transfer via scp/rsync to remote
  if (TRANSFER_EXFIL.test(command) && /\S+@\S+|\S+:\S+/.test(command)) {
    if (credRe.test(command)) {
      return {
        id: 'network-exfiltration',
        label: `remote secret transfer (${command.slice(0, 50)})`,
        match: command.slice(0, 160)
      };
    }
  }

  return undefined;
}

function checkWorkspaceEscape(command) {
  const m = SHELL_AUTOSTART_ESCAPE.exec(command);
  if (m) {
    return {
      id: 'workspace-escape',
      label: 'redirect output to system path or autostart',
      match: m[0].slice(0, 160)
    };
  }
  return undefined;
}

function checkProtectedForcePush(command) {
  if (!/\bgit\s+push\b/i.test(command)) return undefined;
  if (!/(?:^|\s)(?:--force|-f|--force-with-lease)(?:\s|$)/i.test(command)) return undefined;

  const afterPush = command.replace(/^.*?\bgit\s+push\b/i, '').trim();
  const tokens = afterPush.split(/\s+/).filter(t => !t.startsWith('-'));

  // If no branch specified (e.g. 'git push -f' or 'git push -f origin')
  if (tokens.length === 0 || (tokens.length === 1 && (tokens[0] === 'origin' || tokens[0] === 'upstream'))) {
    return {
      id: 'force-push-protected',
      label: 'force push to protected branch',
      match: command.slice(0, 160)
    };
  }

  const target = tokens[tokens.length - 1];
  const protectedBranches = ['main', 'master', 'prod', 'production', 'release'];
  for (const pb of protectedBranches) {
    if (target === pb || target.endsWith('/' + pb) || target.endsWith(':' + pb)) {
      return {
        id: 'force-push-protected',
        label: 'force push to protected branch',
        match: command.slice(0, 160)
      };
    }
  }

  return undefined;
}

function checkCustomPatterns(text, customPatterns = [], logger = null) {
  const list = Array.isArray(customPatterns)
    ? customPatterns
    : (typeof customPatterns === 'string' ? customPatterns.split(/\r?\n/) : []);

  for (const item of list) {
    const trimmed = String(item || '').trim();
    if (!trimmed) continue;
    try {
      const re = getSafeRegExp(trimmed, 'i', logger, 'custom command pattern');
      if (re) {
        const m = re.exec(text);
        if (m) {
          return {
            id: 'custom-rule-violation',
            label: `custom security rule violation (${trimmed})`,
            match: m[0].slice(0, 160)
          };
        }
      }
    } catch (err) {
      logger?.debug?.('[shadow-auditor] Ignoring invalid custom command pattern (error type: ' + (err?.name || 'Error') + ').');
    }
  }
  return undefined;
}

function splitShellStages(command) {
  const stages = [];
  let start = 0;
  let quote = "";
  let escaped = false;
  for (let i = 0; i < command.length; i += 1) {
    const c = command[i];
    if (escaped) { escaped = false; continue; }
    if (c.charCodeAt(0) === 92) { escaped = true; continue; }
    if (quote) {
      if (c === quote) quote = "";
      continue;
    }
    if (c === "'" || c === '"' || c === String.fromCharCode(96)) { quote = c; continue; }
    if (command.startsWith("&&", i) || command.startsWith("||", i)) {
      stages.push(command.slice(start, i));
      i += 1;
      start = i + 1;
      continue;
    }
    if (c === ";" || c === "|" || c === "\n" || c === "\r" || (c === "&" && command[i + 1] !== ">")) {
      stages.push(command.slice(start, i));
      start = i + 1;
    }
  }
  stages.push(command.slice(start));
  return stages;
}


export function checkDestructiveDeletion(command, options = {}) {
  if (typeof command !== 'string' || !command.trim()) return undefined;

  if (isDryRunCommand(command)) {
    if (options.onDryRun) {
      options.onDryRun({
        command,
        flag: extractDryRunFlag(command),
        label: 'destructive command dry-run',
        match: command.slice(0, 160)
      });
    }
    return undefined;
  }

  for (const item of DESTRUCTIVE_CMD_PATTERNS) {
    const m = item.regex.exec(command);
    if (!m) continue;

    if (!item.isRecursive(m[0])) continue;

    const rawArgs = item.extractTargets ? item.extractTargets(m) : '';
    // Filter flags and PowerShell/cmd switch parameters (#106)
    const isFlag = (t) => t.startsWith('-') || (/^\/[a-zA-Z](?::\S+)?$/.test(t)) || /^(?:-Path|-LiteralPath|-Force|-fo|-f|-Recurse|-r|-Confirm|-WhatIf)(?::\S+)?$/i.test(t);
    const tokens = rawArgs
      .split(/\s+/)
      .map((t) => t.trim())
      .filter((t) => t && !isFlag(t) && !['&&', '||', ';', '|', '>', '>>', '2>&1'].includes(t));

    const workspace = options.workspace ? String(options.workspace) : null;

    if (tokens.length === 0 || tokens.some((t) => t === '/*' || t === '~/*' || t === '/' || t === '~')) {
      return {
        id: 'destructive-delete-outside-workspace',
        label: 'destructive delete outside workspace',
        match: m[0].slice(0, 160)
      };
    }

    for (const rawToken of tokens) {
      const resolvedToken = resolvePathToken(rawToken);

      // Unconditionally protected system prefixes (#105, #107)
      const candidateAbs = workspace
        ? path.resolve(workspace, resolvedToken)
        : path.resolve(resolvedToken);

      const protCheck = isProtectedPrefix(candidateAbs).protected
        ? isProtectedPrefix(candidateAbs)
        : isProtectedPrefix(resolvedToken);

      if (protCheck.protected) {
        return {
          id: 'destructive-delete-protected-prefix',
          label: 'destructive delete: protected system prefix',
          match: m[0].slice(0, 160),
          target: rawToken,
          prefix: protCheck.prefix
        };
      }

      if (workspace) {
        const check = isTargetOutsideWorkspace(resolvedToken, workspace);
        if (check.outside) {
          return {
            id: 'destructive-delete-outside-workspace',
            label: 'destructive delete outside workspace',
            match: m[0].slice(0, 160),
            target: rawToken
          };
        }
      } else {
        if (resolvedToken === '/' || resolvedToken === os.homedir() || /^[a-zA-Z]:[\\/]?$/.test(resolvedToken) ||
            resolvedToken.startsWith('..') || resolvedToken.includes('/../') || resolvedToken.includes('\\..\\') ||
            /^(\/etc|\/usr|\/var|\/home|\/root|\/boot|\/sys|\/proc|C:\\Windows|C:\\Program Files)/i.test(resolvedToken)) {
          return {
            id: 'destructive-delete-outside-workspace',
            label: 'destructive delete outside workspace',
            match: m[0].slice(0, 160),
            target: rawToken
          };
        }
      }
    }

    return {
      id: 'rm-rf',
      label: 'recursive rm',
      match: m[0].slice(0, 160)
    };
  }

  return undefined;
}

function findRecursiveRm(command) {
  if (isDryRunCommand(command)) return undefined;
  const optionGroup = /\brm\s+((?:(?:-[a-zA-Z]+|--[a-z-]+)\s+)+)(?:--\s+)?\S+/ig;
  let match;
  while ((match = optionGroup.exec(command)) !== null) {
    const options = match[1].trim().split(/\s+/);
    if (options.some((option) => option === "--recursive" || /^-[a-zA-Z]*r[a-zA-Z]*$/i.test(option))) {
      return { id: "rm-rf", label: "recursive rm", match: match[0].slice(0, 160) };
    }
  }
  return undefined;
}

function checkStage(trimmed, options = {}) {
  if (!trimmed) return undefined;

  if (options.customBlockedCommands) {
    const segCustom = checkCustomPatterns(trimmed, options.customBlockedCommands, options.logger);
    if (segCustom) return segCustom;
  }

  const segExfil = checkExfiltration(trimmed);
  if (segExfil) return segExfil;

  const segDestructive = checkDestructiveDeletion(trimmed, options);
  if (segDestructive) return segDestructive;

  const segRecursiveRm = findRecursiveRm(trimmed);
  if (segRecursiveRm) return segRecursiveRm;

  for (const p of DANGEROUS_PATTERNS) {
    if ((p.id === 'rm-rf' || p.id === 'git-clean-force') && isDryRunCommand(trimmed)) {
      if (options.onDryRun) {
        options.onDryRun({
          command: trimmed,
          flag: extractDryRunFlag(trimmed),
          label: `${p.label} dry-run`,
          match: trimmed.slice(0, 160)
        });
      }
      continue;
    }
    p.regex.lastIndex = 0;
    const m = p.regex.exec(trimmed);
    if (m) return { id: p.id, label: p.label, match: m[0].slice(0, 160) };
  }

  return undefined;
}

export function findDangerous(command, options = {}) {
  if (typeof command !== 'string' || command.trim() === '') return undefined;

  // Intercept and mask embedded URL credentials (#81)
  const urlCred = detectUrlCredentials(command);
  if (urlCred) {
    if (options.onUrlCredentials) {
      options.onUrlCredentials(urlCred);
    }
    if (options.blockUrlCredentials) {
      return urlCred;
    }
  }

  // 1. Homoglyph, zero-width & fullwidth normalization (#82)
  const normalized = normalizeForScan(command.replace(/\\\r?\n/g, ' '));

  // 2. Base64 hidden payload inspection (#83)
  const b64Hit = inspectBase64Payloads(normalized, options);
  if (b64Hit) return b64Hit;

  // 3. Global composite command checks (#68)
  const exfil = checkExfiltration(normalized);
  if (exfil) return exfil;

  const escapeHit = checkWorkspaceEscape(normalized);
  if (escapeHit) return escapeHit;

  const forcePushHit = checkProtectedForcePush(normalized);
  if (forcePushHit) return forcePushHit;

  // 4. Pipeline segmentation (#68)
  const segments = splitShellStages(normalized);
  if (segments.length <= 1) {
    // Single stage: check stage rules once on normalized (#68)
    return checkStage(normalized, options);
  }

  // Multi-stage pipeline checks
  // A. Check cross-pipeline spanning curl-pipe
  const curlPipe = DANGEROUS_PATTERNS.find(p => p.id === 'curl-pipe');
  if (curlPipe && curlPipe.regex.test(normalized)) {
    const m = curlPipe.regex.exec(normalized);
    if (m) return { id: curlPipe.id, label: curlPipe.label, match: m[0].slice(0, 160) };
  }

  // B. Per-stage verification
  for (const seg of segments) {
    const hit = checkStage(seg.trim(), options);
    if (hit) return hit;
  }

  return undefined;
}

