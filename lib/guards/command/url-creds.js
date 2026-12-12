/**
 * @file url-creds.js
 * URL-embedded credentials and base64 payload inspection (#245).
 */

import { findDangerous } from '../command.js';
const URL_CREDENTIALS_RE = /https?:\/\/([^:\s/@]+):([^@\s/]+)@([a-zA-Z0-9.\-_]+(?::\d+)?(?:\/[^\s"']*)?)/i;

export function detectUrlCredentials(command) {
  if (typeof command !== 'string') return null;
  const m = URL_CREDENTIALS_RE.exec(command);
  if (!m) return null;
  const masked = m[0].replace(/:\/\/[^:\s/@]+:[^@\s/]+@/, '://***:***@');
  return {
    id: 'url-credentials',
    label: 'embedded URL credentials',
    match: masked,
    rawMatch: m[0]
  };
}

// Base64 hidden payload inspection (#83, #209)
const MAX_BASE64_TOKENS = 16;
const MAX_BASE64_LEN = 65536;
const BASE64_TOKEN_RE = /\b[A-Za-z0-9+/]{8,}={0,2}\b/g;

export function isPrintableText(str) {
  if (!str || str.length < 4) return false;
  let printableCount = 0;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if ((c >= 32 && c <= 126) || c === 9 || c === 10 || c === 13) {
      printableCount++;
    }
  }
  return (printableCount / str.length) >= 0.8;
}

export function tryDecodeBase64Payload(token) {
  if (typeof token !== 'string' || token.length < 8 || token.length > MAX_BASE64_LEN) return null;
  try {
    const buf = Buffer.from(token, 'base64');
    if (buf.length < 4) return null;

    // 1. Check UTF-16LE (PowerShell -EncodedCommand)
    if (buf.length % 2 === 0) {
      let zeroBytePairs = 0;
      for (let i = 1; i < buf.length; i += 2) {
        if (buf[i] === 0) zeroBytePairs++;
      }
      if (zeroBytePairs >= (buf.length / 2) * 0.7) {
        const utf16Str = buf.toString('utf16le');
        if (isPrintableText(utf16Str)) return utf16Str;
      }
    }

    // 2. Check UTF-8
    const utf8Str = buf.toString('utf8');
    if (isPrintableText(utf8Str)) return utf8Str;

    return null;
  } catch {
    return null;
  }
}

export function inspectBase64Payloads(command, options = {}) {
  if (options._isSubscan || typeof command !== 'string') return undefined;

  // Direct targeted extraction of PowerShell -EncodedCommand / -enc (#209)
  const psMatch = command.match(/(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\s+[^\n;]*?-(?:e(?:nc(?:odedcommand)?)?)\s+(['"]?)([A-Za-z0-9+/=]{8,})\1/i);
  if (psMatch) {
    const rawBlob = psMatch[2];
    const decoded = tryDecodeBase64Payload(rawBlob);
    if (decoded) {
      const subHit = findDangerous(decoded, { ...options, _isSubscan: true });
      if (subHit) {
        return {
          id: subHit.id,
          label: `${subHit.label} (hidden in powershell encoded base64 payload)`,
          match: subHit.match,
          payload: decoded.slice(0, 160)
        };
      }
    }
  }

  BASE64_TOKEN_RE.lastIndex = 0;
  let m;
  let inspected = 0;
  while ((m = BASE64_TOKEN_RE.exec(command)) !== null && inspected < MAX_BASE64_TOKENS) {
    const token = m[0];
    inspected++;
    const decoded = tryDecodeBase64Payload(token);
    if (!decoded) continue;

    const subHit = findDangerous(decoded, {
      ...options,
      _isSubscan: true
    });

    if (subHit) {
      return {
        id: subHit.id,
        label: `${subHit.label} (hidden in base64 payload)`,
        match: subHit.match,
        payload: decoded.slice(0, 160)
      };
    }
  }
  return undefined;
}

/**
 * Static environment variable expansion for path targets (#107).
 */
