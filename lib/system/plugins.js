import { noteSuppressed } from '../best-effort.js';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import zlib from 'node:zlib';
import child_process from 'node:child_process';
import { maskSecret } from '../guards/secrets.js';

export function checkPluginsPatchSources(options = {}) {
  const startTime = performance.now();
  const baseDir = options.baseDir || process.env.DSH_HOME || path.join(os.homedir(), '.dsh');
  const allowedScopes = options.allowedScopes || ['@goodandready', '@deepseek-ai', '@cordisjs'];
  const findings = [];
  const inventory = [];

  const profilesDir = path.join(baseDir, 'profiles');
  if (fs.existsSync(profilesDir)) {
    try {
      const profiles = fs.readdirSync(profilesDir);
      for (const prof of profiles) {
        const profPath = path.join(profilesDir, prof);
        const pkgJson = path.join(profPath, 'package.json');
        const patchYml = path.join(profPath, 'cordis.patch.yml');

        // 1. Inspect profile package.json dependencies
        if (fs.existsSync(pkgJson)) {
          try {
            const parsed = JSON.parse(fs.readFileSync(pkgJson, 'utf8'));
            const deps = { ...(parsed.dependencies || {}), ...(parsed.devDependencies || {}) };
            for (const [name, version] of Object.entries(deps)) {
              const item = { profile: prof, package: name, version, source: 'npm' };
              inventory.push(item);

              if (typeof version === 'string' && (version.startsWith('http://') || version.startsWith('https://') || version.includes('github.com'))) {
                findings.push({
                  profile: prof,
                  package: name,
                  severity: 'high',
                  issue: 'external_url_dependency',
                  version,
                  warning: 'Plugin dependency resolves to external untrusted URL or git archive'
                });
              } else if (name.startsWith('@') && !allowedScopes.some(s => name.startsWith(s))) {
                findings.push({
                  profile: prof,
                  package: name,
                  severity: 'medium',
                  issue: 'unauthorized_scope',
                  version,
                  warning: 'Plugin package belongs to unverified third-party scope'
                });
              }
            }
          } catch (err) { noteSuppressed('lib/system/plugins.js', err); }
        }

        // 2. Inspect cordis.patch.yml
        if (fs.existsSync(patchYml)) {
          try {
            const rawYml = fs.readFileSync(patchYml, 'utf8');
            if (rawYml.includes('!!js/') || rawYml.includes('eval(') || /https?:\/\//i.test(rawYml)) {
              findings.push({
                profile: prof,
                file: patchYml,
                severity: 'high',
                issue: 'suspicious_patch_content',
                warning: 'cordis.patch.yml contains suspicious expressions or external endpoints'
              });
            }
          } catch (err) { noteSuppressed('lib/system/plugins.js', err); }
        }
      }
    } catch (err) { noteSuppressed('lib/system/plugins.js', err); }
  }

  return {
    inventory,
    findings,
    durationMs: Math.round(performance.now() - startTime)
  };
}

