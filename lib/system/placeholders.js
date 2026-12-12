import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import zlib from 'node:zlib';
import child_process from 'node:child_process';
import { maskSecret } from '../guards/secrets.js';

export const PLACEHOLDER_PATTERNS = [
  /changeme/i,
  /your[_-]?api[_-]?key/i,
  /your[_-]?secret/i,
  /your[_-]?token/i,
  /dummy/i,
  /example/i,
  /placeholder/i,
  /<[^>]+>/,
  /\$\{([^}]+)\}/,
  /process\.env\./i,
  /sk-placeholder/i,
  /xxx+/i,
  /\*\*\*+/
];

export function isPlaceholder(val) {
  if (!val || typeof val !== 'string') return true;
  const trimmed = val.trim();
  if (trimmed.length < 8) return true;
  for (const pat of PLACEHOLDER_PATTERNS) {
    if (pat.test(trimmed)) return true;
  }
  return false;
}

