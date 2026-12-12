/**
 * @file regex-safety.js
 * Guarded RegExp construction for operator-supplied patterns (#245).
 */

const REGEX_CACHE = new Map();
const MAX_REGEX_LEN = 256;
const DANGEROUS_QUANTIFIERS = /(\+|\*|\{.+?\})\s*(\+|\*|\{.+?\})|(\([^)]+?[+*]\)[+*])/;

export function getSafeRegExp(pattern, flags = 'i', logger = null, context = 'custom pattern') {
  const key = `${flags}:${pattern}`;
  if (REGEX_CACHE.has(key)) return REGEX_CACHE.get(key);

  if (pattern.length > MAX_REGEX_LEN || DANGEROUS_QUANTIFIERS.test(pattern)) {
    logger?.debug?.(`[shadow-auditor] Rejecting potentially catastrophic or oversized ${context}: ${pattern.slice(0, 50)}`);
    return null;
  }

  try {
    const re = new RegExp(pattern, flags);
    if (REGEX_CACHE.size >= 100) {
      const firstKey = REGEX_CACHE.keys().next().value;
      REGEX_CACHE.delete(firstKey);
    }
    REGEX_CACHE.set(key, re);
    return re;
  } catch (err) {
    logger?.debug?.('[shadow-auditor] Ignoring invalid ' + context + ' (error type: ' + (err?.name || 'Error') + ').');
    return null;
  }
}

// Zero-width and formatting characters to strip (#82)
