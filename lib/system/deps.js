import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import zlib from 'node:zlib';
import child_process from 'node:child_process';
import { maskSecret } from '../guards/secrets.js';

export async function checkDepsSupplyChain(options = {}) {
  const startTime = performance.now();
  const timeoutMs = options.timeoutMs || 3000;
  const packages = options.packages || {
    '@goodandready/dsh-shadow-auditor': '0.2.26'
  };

  const payload = {
    name: 'dsh-supply-chain-audit',
    version: '1.0.0',
    requires: packages,
    dependencies: {}
  };

  for (const [pkg, ver] of Object.entries(packages)) {
    payload.dependencies[pkg] = { version: ver };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    const res = await fetch('https://registry.npmjs.org/-/npm/v1/security/audits', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'accept': 'application/json'
      },
      body: JSON.stringify(payload),
      signal: controller.signal
    });
    clearTimeout(timer);

    if (!res.ok) {
      return {
        ok: false,
        status: res.status,
        vulnerabilities: [],
        offline: false,
        durationMs: Math.round(performance.now() - startTime)
      };
    }

    const data = await res.json();
    const vulns = [];
    if (data.metadata && data.metadata.vulnerabilities) {
      vulns.push({
        total: data.metadata.totalDependencies || 0,
        summary: data.metadata.vulnerabilities
      });
    }

    return {
      ok: true,
      status: 200,
      advisories: data.advisories || {},
      metadata: data.metadata || {},
      vulnerabilities: vulns,
      offline: false,
      durationMs: Math.round(performance.now() - startTime)
    };
  } catch (err) {
    return {
      ok: false,
      offline: true,
      error: err.name === 'AbortError' ? 'Timeout reaching npm registry' : err.message,
      vulnerabilities: [],
      durationMs: Math.round(performance.now() - startTime)
    };
  }
}

/**
 * Checks network interface bindings for wildcard listener exposures (#92).
 * Inspects Linux /proc/net/tcp and node os.networkInterfaces.
 * Flags bindings to 0.0.0.0 or :: that expose DSH services externally.
 * @param {object} [options]
 * @param {number[]} [options.watchedPorts]
 * @returns {object}
 */
