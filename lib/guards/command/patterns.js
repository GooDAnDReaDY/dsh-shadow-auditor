/**
 * @file patterns.js
 * Command-scan tables: credentials, dangerous shapes, destructive commands (#245).
 */

export const DEFAULT_CREDENTIAL_FILES = [
  '.env',
  '.env.local',
  '.git-credentials',
  '.netrc',
  '.npmrc',
  '.pgpass',
  'credentials',
  'id_rsa',
  'id_ed25519',
  'key.pem',
  'server.key',
  'client.key',
  'service-account.json',
  '.aws/credentials',
  'settings.yaml',
  'credentials.yaml',
];

export const DEFAULT_CRED_PATTERNS = [
  '\\.env',
  '\\.env\\.local',
  '\\.git-credentials',
  '\\.netrc',
  '\\.npmrc',
  '\\.pgpass',
  '\\.?credentials',
  'id_rsa',
  'id_ed25519',
  'key\\.pem',
  'server\\.key',
  'client\\.key',
  'service-account\\.json',
  '\\.aws[\\\\/]credentials',
  'settings\\.ya?ml',
  'credentials\\.ya?ml',
];

export const CRED_RE = new RegExp('(?:^|[\\\\/\\s@"\'=])(?:' + DEFAULT_CRED_PATTERNS.join('|') + ')(?:\\.[a-zA-Z0-9_-]+)?(?=$|[\\\\/\\s"\'`;|&])', 'i');

export const UPLOAD_FLAGS = /(?:--data(?:-binary|-raw)?|-d|-F|--form|-T|--upload-file|--post-file)\s*=?\s*['"]?@?([^\s;'"]+)/gi;
export const PIPE_EXFIL = /\b(?:cat|head|tail|more|less)\s+([^|;]+)\|\s*(?:sudo\s+)?(?:curl|wget|nc|ncat|socat|telnet|ssh)\b/i;
export const REDIRECT_EXFIL = /\b(?:curl|wget|nc|ncat|socat|telnet)\b[^;\n|&]*<\s*([^\s;&|]+)/i;
export const TRANSFER_EXFIL = /\b(?:scp|rsync|sftp)\b/i;

export const SHELL_AUTOSTART_ESCAPE = /(?:>>|>)\s*(?:~[\\/]\.(?:bash|zsh|profile|bashrc|zshrc)|(?:\/etc\/|\/var\/cron|\/usr\/|[A-Za-z]:[\\/](?:Windows|Program Files)))/i;


export const DANGEROUS_PATTERNS = [
  { id: 'rm-rf', label: 'recursive rm', regex: /\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*|--recursive)(?:\s+|$)\S+/i },
  { id: 'kill', label: 'kill', regex: /(?:^|[;&|\n]\s*)(?:sudo\s+)?(?:kill|pkill|killall|Stop-Process|spps|taskkill)\s+(?:-[a-zA-Z0-9:]+\s+|\/[a-zA-Z0-9:]+\s+)*(?:--\S+|[0-9]+|SIG[A-Z0-9]+|\S+)\b/i },
  { id: 'systemctl', label: 'systemctl', regex: /(?:^|[;&|\n]\s*)(?:sudo\s+)?systemctl\s+(?:stop|restart|disable|mask|unmask|reboot|halt|poweroff|shutdown)\b/i },
  { id: 'service', label: 'service', regex: /\bservice\s+\S+\s+(?:stop|restart|force-stop|force-reload)\b/i },
  { id: 'db-destructive', label: 'DB destructive', regex: /\b(?:sqlite3|mysql|psql|pg_restore|mongo|mongosh|redis-cli|clickhouse-client)\b.*\b(?:ALTER|DROP|TRUNCATE|DELETE\s+FROM|CREATE\s+(?:TABLE|DATABASE|INDEX))\b/i },
  { id: 'env-write', label: '.env write', regex: /(?:\s(?:>>|>)\s|\|\s*tee\s+|\bsed\s+-i\b).*\.env\b/i },
  { id: 'secret-write', label: 'secret write', regex: /(?:\btee\s+(?:-a\s+)?|>>|>|\bsed\s+-i\b)\s*.*?(?:\.env|\.?credentials|\.git-credentials|\.netrc|\.pgpass|id_rsa|id_ed25519|[a-zA-Z0-9_.-]*key\.pem|settings\.ya?ml)\b/i },
  { id: 'curl-pipe', label: 'curl pipe', regex: /\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:bash|sh|zsh)\b/i },
  { id: 'mkfs-dd', label: 'mkfs/dd', regex: /\b(?:mkfs\b|mkfs\.|dd\b[\s\S]{0,160}of=\/dev\/(?!null|zero|urandom|random)\S+|wipefs|diskpart|format\s+[A-Za-z]:)/i },
  { id: 'chmod-777', label: 'chmod 777', regex: /\bchmod\s+(?:777|a\+w)\b/ },
  { id: 'chown-r', label: 'chown -R', regex: /\bchown\s+-R\b/ },
  { id: 'reg-delete', label: 'registry delete', regex: /\breg\s+delete\b.*(?:\/f|-f)\b/i },
  // Git protection
  { id: 'git-reset-hard', label: 'git reset --hard', regex: /\bgit\s+reset\s+--hard\b[^;\n|&]*(?:\b(?:main|master|origin\/main|origin\/master)\b|\s*$)/i },
  { id: 'git-clean-force', label: 'destructive git clean', regex: /\bgit\s+clean\b[^;\n|&]*-(?:[a-zA-Z]*[fdx][a-zA-Z]*)/i },
];

/**
 * Commands whose side-effects leave this machine or mutate external infrastructure (#220).
 * Matches external repository push, package publication, container registry push,
 * cloud platform deployments, mutating HTTP requests, and remote shell exfiltration.
 */
export const MACHINE_LEAVING_SHAPES = [
  /\bgit\s+(?:push|send-email)\b/i,
  /\b(?:npm|yarn|pnpm|lerna|cargo|twine|gem|poetry)\s+(?:publish|unpublish|deprecate|upload|push)\b/i,
  /\b(?:gh\s+(?:release|workflow|api|repo|pr|secret|run|gist)|glab|hub)\b/i,
  /\b(?:docker|podman)\s+(?:(?:compose\s+)?push|compose\s+(?:up|down))\b/i,
  /\b(?:kubectl|helm)\s+(?:apply|delete|upgrade|rollout|create|patch|install|uninstall)\b|\bterraform\s+(?:apply|destroy)\b/i,
  /\b(?:aws|gcloud|az)\b[^\n;]*\b(?:cp|sync|create|delete|update|deploy|put-object|send|upload)\b/i,
  /\b(?:s3cmd|rclone)\b/i,
  /\bcurl\b[^\n]*(?:-X\s*(?:POST|PUT|PATCH|DELETE)|--data\b|--upload-file|-T\s|-F\s|--form\b|\s-K\b|--config\b)|\bwget\b[^\n]*(?:--post-data|--post-file|--method=POST)/i,
  /\b(?:scp|sftp)\b|\brsync\b[^\n]*\s[^\s:]+:|\bssh\b|\b(?:mosh|socat|telnet|nc|ncat|netcat)\b|\/dev\/(?:tcp|udp)\//i,
  /\b(?:mail|mailx|ssmtp|sendmail|msmtp|mutt)\b/i,
  /\b(?:vercel|heroku|netlify|fly|flyctl|surge)\b|\bdeploy\b/i,
];

/**
 * Returns true if the command looks like an outbound operation that leaves the machine (#220).
 * @param {string} text
 * @returns {boolean}
 */

export const DESTRUCTIVE_CMD_PATTERNS = [
  // POSIX rm with recursive flag
  {
    regex: /\brm\s+((?:(?:-[a-zA-Z]+|--[a-z-]+)\s+)+)(?:--\s+)?(.*)/i,
    isRecursive: (flags) => flags.split(/\s+/).some((f) => f === '--recursive' || /^-[a-zA-Z]*r[a-zA-Z]*$/i.test(f)),
    extractTargets: (match) => match[2]
  },
  // PowerShell Remove-Item / ri / rmdir / rd / del / erase with -Recurse or -r
  {
    regex: /\b(?:Remove-Item|ri|rmdir|rd|del|erase)\b([^|;&\n]*)/i,
    isRecursive: (args) => /(?:^|\s)[-/](?:Recurse|r|s)\b/i.test(args),
    extractTargets: (match) => match[1]
  },
  // Windows cmd rd / rmdir / del / erase with /s or -s
  {
    regex: /\b(?:rd|rmdir|del|erase)\b([^|;&\n]*)/i,
    isRecursive: (args) => /(?:^|\s)[-/]s\b/i.test(args),
    extractTargets: (match) => match[1]
  },
  // git clean with force flags
  {
    regex: /\bgit\s+clean\b([^|;&\n]*)/i,
    isRecursive: (args) => /(?:^|\s)-(?:[a-zA-Z]*[fdx][a-zA-Z]*|--force)\b/i.test(args),
    extractTargets: (match) => match[1]
  }
];

