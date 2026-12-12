/**
 * @file version.js
 * Installed package version, used as the diff-cache ruleset identity (#244).
 */

import { createRequire } from 'node:module';

export function packageVersion() {
  try {
    return String(createRequire(import.meta.url)('../package.json').version || 'v1.0.0');
  } catch {
    return 'v1.0.0';
  }
}
