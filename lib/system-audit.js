import { noteSuppressed } from './best-effort.js';
/**
 * @file system-audit.js
 * Read-only host audit orchestrator (#245). Collectors live in ./system/*.
 */

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import zlib from 'node:zlib';
import child_process from 'node:child_process';
import { maskSecret } from './guards/secrets.js';

export { PLACEHOLDER_PATTERNS, isPlaceholder } from './system/placeholders.js';
export { CONFIG_SECRET_PATTERNS, checkConfigSecrets } from './system/config.js';
export { checkConfigPermissions } from './system/config.js';
export { checkEnvSecrets } from './system/env.js';
export { checkDepsSupplyChain } from './system/deps.js';
export { checkNetworkBindings } from './system/network.js';
export { checkSessionsSensitive } from './system/sessions.js';
export { checkPluginsPatchSources } from './system/plugins.js';

import { checkConfigSecrets, checkConfigPermissions } from './system/config.js';
import { checkEnvSecrets } from './system/env.js';
import { checkDepsSupplyChain } from './system/deps.js';
import { checkNetworkBindings } from './system/network.js';
import { checkSessionsSensitive } from './system/sessions.js';
import { checkPluginsPatchSources } from './system/plugins.js';

export async function runSystemAudit(options = {}) {
  const startTime = performance.now();
  const rawScopes = options.scopes || ['all'];
  const allScopes = ['config', 'plugins', 'paths', 'network', 'env', 'permissions', 'supply_chain', 'sessions', 'patch_sources'];
  const scopes = rawScopes.includes('all') ? allScopes : rawScopes;
  const sampleLimit = options.sampleLimit || 50;
  const baseDir = options.baseDir || process.env.DSH_HOME || path.join(os.homedir(), '.dsh');

  const report = {
    timestamp: new Date().toISOString(),
    scopes,
    summary: { totalFindings: 0, critical: 0, high: 0, medium: 0, low: 0 },
    sections: {}
  };

  // 1. Config Scope (#88)
  if (scopes.includes('config')) {
    const configResult = checkConfigSecrets({ baseDir, sampleLimit });
    report.sections.config = {
      filesScanned: configResult.filesScanned,
      findingsCount: configResult.findings.length,
      findings: configResult.findings
    };
    for (const f of configResult.findings) {
      report.summary.totalFindings++;
      if (f.severity === 'critical') report.summary.critical++;
      else if (f.severity === 'high') report.summary.high++;
      else if (f.severity === 'medium') report.summary.medium++;
      else report.summary.low++;
    }
  }

  // 2. Env Scope (#90)
  if (scopes.includes('env')) {
    const envResult = checkEnvSecrets({ sampleLimit });
    report.sections.env = {
      scannedVariables: envResult.scannedCount,
      findingsCount: envResult.findings.length,
      findings: envResult.findings
    };
    for (const f of envResult.findings) {
      report.summary.totalFindings++;
      if (f.severity === 'critical') report.summary.critical++;
      else if (f.severity === 'high') report.summary.high++;
      else if (f.severity === 'medium') report.summary.medium++;
      else report.summary.low++;
    }
  }

  // 3. Permissions Scope (#89)
  if (scopes.includes('permissions')) {
    const permResult = checkConfigPermissions({ baseDir });
    report.sections.permissions = {
      skipped: permResult.skipped,
      platform: permResult.platform,
      findingsCount: permResult.findings.length,
      findings: permResult.findings
    };
    for (const f of permResult.findings) {
      report.summary.totalFindings++;
      if (f.severity === 'high') report.summary.high++;
      else if (f.severity === 'medium') report.summary.medium++;
    }
  }

  // 4. Paths Scope
  if (scopes.includes('paths')) {
    const sensitiveLocations = [
      path.join(os.homedir(), '.ssh'),
      path.join(os.homedir(), '.gnupg'),
      path.join(os.homedir(), '.dsh'),
      path.join(os.homedir(), '.aws')
    ];
    const pathFindings = [];
    for (const p of sensitiveLocations) {
      if (fs.existsSync(p)) {
        try {
          const stat = fs.statSync(p);
          const mode = (stat.mode & 0o777).toString(8);
          pathFindings.push({ path: p, exists: true, permissions: mode });
        } catch {
          pathFindings.push({ path: p, exists: true, permissions: 'unknown' });
        }
      }
    }
    report.sections.paths = { pathsChecked: sensitiveLocations.length, details: pathFindings };
  }

  // 5. Plugins Scope
  if (scopes.includes('plugins')) {
    const profilesDir = path.join(baseDir, 'profiles');
    const installed = [];
    if (fs.existsSync(profilesDir)) {
      try {
        const entries = fs.readdirSync(profilesDir);
        installed.push(...entries);
      } catch (err) { noteSuppressed('lib/system-audit.js', err); }
    }
    report.sections.plugins = { profilesFound: installed };
  }

  // 6. Network Scope (#92)
  if (scopes.includes('network')) {
    const netResult = checkNetworkBindings();
    report.sections.network = {
      defaultLoopbackOnly: true,
      listeningSocketsCount: netResult.listeningSocketsCount,
      findingsCount: netResult.findings.length,
      findings: netResult.findings,
      externalInterfaces: netResult.externalInterfaces
    };
    for (const f of netResult.findings) {
      report.summary.totalFindings++;
      if (f.severity === 'high') report.summary.high++;
      else if (f.severity === 'medium') report.summary.medium++;
    }
  }

  // 7. Supply Chain Scope (#91)
  if (scopes.includes('supply_chain')) {
    const supplyResult = await checkDepsSupplyChain(options.supplyChainOptions);
    report.sections.supply_chain = supplyResult;
  }

  // 8. Sessions Scope (#93)
  if (scopes.includes('sessions')) {
    const sessResult = checkSessionsSensitive({ sampleLimit });
    report.sections.sessions = {
      filesInspected: sessResult.filesInspected,
      findingsCount: sessResult.findings.length,
      findings: sessResult.findings
    };
    for (const f of sessResult.findings) {
      report.summary.totalFindings++;
      if (f.severity === 'critical') report.summary.critical++;
      else if (f.severity === 'high') report.summary.high++;
      else report.summary.medium++;
    }
  }

  
  // 9. Patch Sources Scope (#94)
  if (scopes.includes('patch_sources') || scopes.includes('plugins')) {
    const patchResult = checkPluginsPatchSources({ baseDir });
    report.sections.patch_sources = patchResult;
    for (const f of patchResult.findings) {
      report.summary.totalFindings++;
      if (f.severity === 'high') report.summary.high++;
      else report.summary.medium++;
    }
  }

  report.durationMs = Math.round(performance.now() - startTime);
  return report;
}
