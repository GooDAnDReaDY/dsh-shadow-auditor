import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import zlib from 'node:zlib';
import child_process from 'node:child_process';
import { maskSecret } from '../guards/secrets.js';
import { isPlaceholder } from './placeholders.js';
import { CONFIG_SECRET_PATTERNS } from './config.js';

export function checkEnvSecrets(options = {}) {
  const startTime = performance.now();
  const envSource = options.env || process.env;
  const sampleLimit = options.sampleLimit || 50;
  const findings = [];
  const envKeys = Object.keys(envSource);

  for (const key of envKeys) {
    if (findings.length >= sampleLimit) break;
    const val = envSource[key];
    if (typeof val !== 'string' || val.length < 8) continue;

    // Check key name relevance or value length
    const keySuspicious = /secret|key|token|password|auth|credential|api[_-]?key/i.test(key);
    if (!keySuspicious && val.length < 20) continue;

    if (isPlaceholder(val)) continue;

    // Pattern matching against known token structures
    let matchedRule = null;
    let severity = 'high';

    for (const pat of CONFIG_SECRET_PATTERNS) {
      pat.regex.lastIndex = 0;
      if (pat.regex.test(val)) {
        matchedRule = pat.ruleId;
        severity = pat.severity;
        break;
      }
    }

    if (!matchedRule && keySuspicious && val.length >= 16) {
      matchedRule = 'ENV-SUSPICIOUS-KEY';
      severity = 'high';
    }

    if (matchedRule) {
      findings.push({
        variable: key,
        ruleId: matchedRule,
        severity,
        maskedValue: maskSecret(val)
      });
    }
  }

  return {
    scannedCount: envKeys.length,
    findings,
    durationMs: Math.round(performance.now() - startTime)
  };
}

/**
 * Live dependency vulnerability check via npm audit API (#91).
 * Queries npm registry security endpoint with a timeout (default 3000ms).
 * Degrades gracefully when offline or network fails.
 * @param {object} [options]
 * @param {object} [options.packages] Dictionary of packageName: version
 * @param {number} [options.timeoutMs]
 * @returns {Promise<object>}
 */
