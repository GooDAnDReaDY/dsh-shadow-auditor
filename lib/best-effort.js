export function noteSuppressed(label, error) {
  if (process.env.DSH_SHADOW_AUDITOR_DEBUG !== '1') return;
  process.stderr.write('[dsh-shadow-auditor] ' + label + ': ' + String(error?.message || error) + '\n');
}
