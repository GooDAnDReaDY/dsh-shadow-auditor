import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import zlib from 'node:zlib';
import child_process from 'node:child_process';
import { maskSecret } from '../guards/secrets.js';

export function checkNetworkBindings(options = {}) {
  const startTime = performance.now();
  const watchedPorts = options.watchedPorts || [3000, 3080, 5173, 8080];
  const findings = [];
  const listeningSockets = [];

  // 1. Linux procfs TCP listener inspection
  if (process.platform === 'linux' && fs.existsSync('/proc/net/tcp')) {
    try {
      const parseProcTcp = (filePath, isIpv6 = false) => {
        if (!fs.existsSync(filePath)) return;
        const lines = fs.readFileSync(filePath, 'utf8').split('\n');
        for (let i = 1; i < lines.length; i++) {
          const line = lines[i].trim();
          if (!line) continue;
          const parts = line.split(/\s+/);
          const state = parts[3]; // '0A' is TCP_LISTEN
          if (state !== '0A') continue;

          const localAddr = parts[1];
          const [ipHex, portHex] = localAddr.split(':');
          const port = parseInt(portHex, 16);

          let isWildcard = false;
          let isLoopback = false;

          if (!isIpv6) {
            // IPv4 hex is little-endian: 00000000 is 0.0.0.0, 0100007F is 127.0.0.1
            if (ipHex === '00000000') isWildcard = true;
            else if (ipHex.startsWith('0100007F')) isLoopback = true;
          } else {
            // IPv6 wildcard is all zeros
            if (/^0+$/.test(ipHex)) isWildcard = true;
            else if (ipHex.endsWith('000000000000000000000001')) isLoopback = true;
          }

          listeningSockets.push({
            port,
            isWildcard,
            isLoopback,
            proto: isIpv6 ? 'tcp6' : 'tcp'
          });

          if (watchedPorts.includes(port) && isWildcard) {
            findings.push({
              port,
              protocol: isIpv6 ? 'IPv6' : 'IPv4',
              binding: isIpv6 ? '::' : '0.0.0.0',
              severity: 'high',
              warning: `Port ${port} listens on wildcard interface ${isIpv6 ? '::' : '0.0.0.0'} without loopback restriction`,
              recommendation: `Bind DSH server explicitly to 127.0.0.1 or localhost`
            });
          }
        }
      };

      parseProcTcp('/proc/net/tcp', false);
      parseProcTcp('/proc/net/tcp6', true);
    } catch (err) { if (err) { /* best-effort */ }
      // Silently proceed
    }
  }

  // 2. Fallback / supplementary network interfaces check
  const interfaces = os.networkInterfaces();
  const externalIps = [];
  for (const [ifName, addrs] of Object.entries(interfaces)) {
    for (const addr of addrs || []) {
      if (!addr.internal && (addr.family === 'IPv4' || addr.family === 4)) {
        externalIps.push({ interface: ifName, address: addr.address });
      }
    }
  }

  return {
    listeningSocketsCount: listeningSockets.length,
    findings,
    externalInterfaces: externalIps,
    durationMs: Math.round(performance.now() - startTime)
  };
}

/**
 * Scans historical DSH session archives for sensitive data and leaked secrets (#93).
 * Supports plain JSON/JSONL, .gz (gzip), and .zst (zstd) streams.
 * Includes sample bounds and per-file size limits to prevent memory bloat.
 * @param {object} [options]
 * @param {string} [options.sessionsDir]
 * @param {number} [options.sampleLimit]
 * @param {number} [options.maxFileSizeMb]
 * @returns {object}
 */
