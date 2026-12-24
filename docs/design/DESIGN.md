# DESIGN.md — @goodandready/dsh-shadow-auditor

Version: 0.2.48

## Product / Purpose
- Назначение: Фоновый аудит безопасности, детект утечек секретов в коде/дифах, защита от разрушительных шелл-команд, эксфильтрации данных и шлюз безопасности кода (Code-Security Diff Gate) в DeepSeek Harness (DSH).
- Аудитория: Разработчики и администраторы инсталляций DeepSeek Harness.
- Статус: Активный production-плагин (v0.2.x).

## User Surfaces
- Web/UI: Карточка настроек плагина во вкладке «Настройки → Плагины → Настройки плагинов» (`settings.plugin.item`).
- DSH UI / settings / slots: Слот `settings.plugin.item` со сворачиваемой карточкой `PluginCard`; слот `conversation.session.header.utilities` для значка безопасности `AuditShieldChip`.
- API: HTTP GET `/dsh-shadow-auditor/audit` (JSON со статусом последнего сканирования и конфигурацией).
- CLI: Слэш-команда `/audit` в чате DSH с флагами `--turn`, `--all`, `--json`, `--since=YYYY-MM-DD`, `--limit=N` (по умолчанию 50 последних записей).
- Документация: `README.md`, `README.ru.md`, `README.zh.md`.

## Visual Direction
- Атмосфера: Строгий, нативный стиль ядра DSH без визуального шума.
- Утверждённые референсы: Карточки настроек ядра DSH («Консоль», «Цикл агента»).
- Не копировать: Сторонние UI-библиотеки, несоответствующие ядру стили, инлайновые хардкод-цвета.

## Foundations
- Цвета и роли: Исключительно CSS-переменные темы DSH (`--dsw-alias-border-l2`, `--dsw-alias-bg-layer-3`, `--dsw-alias-label-primary`, `--dsw-alias-label-secondary`, `--dsw-alias-color-danger`, `--dsw-alias-color-warning`, `--dsw-alias-color-success`).
- Типографика: Системный шрифт ядра DSH; заголовки 15px/600, пояснения 13px, бейджи 12px.
- Сетка, отступы, responsive: Радиус карточки 12px, паддинги 14px 16px, поля форм с отступами 12px.
- Accessibility: Заголовок карточки является нативной кнопкой с `aria-expanded`, поля формы снабжены `label` и `disabled`-состояниями при недоступности бэкенда.

## Components And States
- Компоненты: `PluginCard` со сворачиваемой шапкой, статусным бейджем (GREEN/YELLOW/RED), шевроном раскрытия, переключателями защит и полями конфигурации логирования;
  - `AuditShieldChip`: интерактивный чип-щит в шапке сессии (`conversation.session.header.utilities`), отображающий уровень безопасности в реальном времени с всплывающим окном.
- Loading / empty / error / success:
  - `loading`: Отображение индикатора загрузки `Загрузка…` / `Loading…`.
  - `unavailable`: Блокировка формы (`disabled`), индикатор `Настройки временно недоступны` / `Settings service unavailable`.
  - `error`: Вывод сообщения об ошибке сохранения в подвале карточки.
  - `success`: Вывод уведомления `Сохранено` / `Saved`.
- Формы, валидация и действия:
  - Чекбоксы: `strictSecretScanning`, `blockDangerousCommands`, `enableHeaderShield` (видимость значка щита в шапке чата), `enableAuditBadge` (бейдж в диалогах подтверждения), `enableAuditLog`.
  - Числовые поля: `maxFileSizeMb` (лимит файла в МБ), `retentionDays` (хранение в днях).
  - Кнопка «Сохранить» / «Save» с анимацией сохранения.

## User Flows
- Настройка политик аудита: открытие «Настройки → Плагины», раскрытие карточки «Теневой аудитор безопасности», изменение параметров, сохранение.
- Оперативный аудит в чате: ввод `/audit` в диалоге, получение сводной Markdown-ведомости операций и заблокированных действий агента.

## Do / Don't
- Do: Проверять `status` снимка настроек (`ready` vs `unavailable` vs `loading`), блокировать контролы при `unavailable`.
- Do: Использовать `ctx.slots.inject('settings.plugin.item', ...)` без delayed fallback таймеров.
- Don't: Использовать захардкоженные цвета (`#fff`, `#000`), хардкодить `setTimeout` fallback на `settings.section`.

## Locked Design Decisions
- 2026-09-02 — Карточка настроек размещается строго в `settings.plugin.item`; отдельный боковой раздел запрещён, чтобы не загромождать плоский список навигации ядра.
- 2026-09-06 — При `snap.status !== 'ready'` форма и кнопка сохранения блокируются (`disabled: true`), предотвращая ложное редактирование при недоступности сервиса настроек.
- 2026-09-08 — Интерактивный бейдж безопасности `AuditShieldChip` зарегистрирован в слот `conversation.session.header.utilities` (`id: 'dsh-shadow-auditor-chip'`) с полной изоляцией стилей и переменными тем ядра DSH.
- 2026-09-08 — Чтение журнала аудита ограничено `readRecent(limit)` без распаковки архивных `.gz` файлов для исключения OOM.
- 2026-09-08 — Исключены ложные срабатывания безопасных команд (разрешены `grep -i kill`, `systemctl status`, `systemctl is-active`).
- 2026-09-08 — Утечки памяти устранены: карты сессий снабжены LRU-ограничением и слушателями очистки при уничтожении сессий.
- 2026-09-08 — Удален шумный инструмент `shadow_auditor_rules_list`; политики безопасности функционируют декларативно.
- 2026-09-08 — Интегрирован Code-Security Diff Gate (v0.2.6): инспекция диффов и модификаций файлов по трём доменам (Secrets с энтропией Шеннона, SAST-паттерны SQLi/Command Injection/Path Traversal/Eval, эвристики Prompt-Injection).
- 2026-09-08 — Поддерживаются режимы diffGateMode: disabled, warning (формирование находок и аудит), block (блокировка выполнения с рекомендациями по исправлению).
- 2026-09-08 — Реализован механизм подавления ложных срабатываний через директиву в коде `// shadow-audit-ignore: <ruleId>` или `# shadow-audit-ignore: <ruleId>`.
- 2026-09-08 — Рекомендации по исправлению строго рекомендательные (suggestion-only); автоматическое изменение или коммит кода шлюзом запрещены.
## 10. v0.2.7 Stability Refinements & False-Positive Elimination

### 10.1 False-Positive Elimination in Command Guard
- Refined `secret-write` regex in `lib/guards/command.js`: destination targeting now strictly matches credentials and secret files (`.env`, `.credentials`, `.git-credentials`, `.netrc`, `.pgpass`, `id_rsa`, `id_ed25519`, `*key.pem`) without falsely matching developer scripts such as `check_token.js` or test suites `test_secret.py`.

### 10.2 Noise Suppression in Diff Gate SAST
- Lines recognized as comments (`//`, `#`, `*`, `/*`) bypass dynamic code execution and SQL injection rules in `lib/diff-gate/sast.js`, eliminating false alerts on explanatory comments while keeping real secret detection intact.
- Path traversal (`SAST-PATH-001`) permits safe resolution via `import.meta.url` and `__dirname`.

### 10.3 Test Suite & Documentation Isolation in Diff Gate
- Prompt injection heuristics are bypassed for test files (`test/**`, `*.test.*`, `*.spec.*`) and fixtures, enabling security test suites to run without self-blocking.
- Overly long lines in unified diffs (> 2048 characters) are truncated before scanning to eliminate CPU lockup on minified bundles.

### 10.4 Slash Command Memory Safety & UI Polling
- `/audit` slash command in chat defaults to bounded reading (`readRecent(flags.limit ?? 50)`) unless explicitly invoked with `--all`, preventing memory bloat on large audit journals.
- `AuditShieldChip` in `lib/client.js` suspends HTTP polling while the browser tab is hidden (`document.hidden`), preserving server and client CPU resources.
- Audit archive rotation errors are safely logged through plugin logger.

## 11. v0.2.8 UI Design System Unification & Robustness

### 11.1 Visual Styling Aligned with `dsh-clinebot`
- **Container Structure**: Adopted four clean, structured section cards (`.sa-section-card`, `.sa-grid-2`, `.sa-row`) matching the DSH design system layout:
  1. `Execution Safety & Guards` (Strict secrets, dangerous command interception, shield chip toggle).
  2. `Code-Security Diff Gate & SAST` (Policy select: Disabled/Warning/Block, SAST analysis toggle, Prompt-injection scanner toggle).
  3. `Audit Trail & Storage` (Persistent JSONL log toggle, gzip size threshold, retention days).
  4. `Live Telemetry & Diagnostics` (Real-time security shield status, recent interception hits with labels and timestamps).
- **Design Tokens**: Standardized onto native DSH variables (`--dsw-alias-border-l2`, `--dsw-alias-bg-layer-3`, `--dsw-alias-bg-layer-2`, `--dsw-alias-label-primary`, `--dsw-alias-label-secondary`, `--dsw-alias-state-brand-primary`).
- **Isolation**: Clean `<style>` tag injection with `id="dsh-shadow-auditor-full-css"` and `data-dsh-plugin="@goodandready/dsh-shadow-auditor"`.

### 11.2 Settings Synchronization & Catch Hardening
- Client draft state correctly binds and syncs `diffGateMode`, `enableSastScan`, and `enablePromptInjectionScan` from the settings snapshot.
- Replaced silent empty catch blocks in `lib/index.js` and `lib/client.js` with logger warnings.

## 12. v0.2.9 Canonical Localization, Packaging Hygiene & Security Evolution

### 12.1 Canonical Language Standard & Localization Policy
- **English & Chinese Only**: Runtime code, guard error messages, slash commands, default notifications, and UI locale dictionaries in `lib/client.js` are strictly in canonical English (`en`) and Chinese (`zh`).
- **Russian Translation Governance**: In accordance with `dhs-plugin-release-workflow`, all Russian UI translations are extracted from plugin code and submitted as tracking issues to `goodandready/dsh-russian-lang` on Gitea.
- **Multilingual Documentation**: `README.md`, `README.ru.md`, and `README.zh.md` remain synchronized in the repository.

### 12.2 Clean Distribution Packaging
- Non-product files (`AGENTS.md`, `index.md`, internal plans, scratch scripts) are untracked from git and excluded from release tarballs.
- Package files are strictly validated with `npm pack --dry-run --json` against the 256 KiB per-file limit.

### 12.3 Five Core Functional Capabilities
1. **Real-Time Interception Feed & Session Log Viewer**:
   - HTTP endpoint `GET /dsh-shadow-auditor/events` with query parameters (`limit`, `filter`, `sessionId`).
   - Interactive UI filter tabs (`All`, `Shell Guard`, `Diff Gate`, `High Risk`) with live refresh.
2. **Configurable Security Policies & Custom Blacklists**:
   - `customBlockedCommands`: multiline regex patterns to block arbitrary shell commands.
   - `sensitivePathPatterns`: multiline file patterns to guard sensitive files.
   - `shellGuardMode`: toggle between `enforce` (blocking) and `audit_only` (warning-only).
3. **Diff Gate Visual Inspector & Safe Remediation Preview**:
   - Structured remediation guidance (`💡 Safe Remediation Suggestion`) rendered directly inside Diff Gate findings.
4. **File Integrity & Secret Anchor Monitor**:
   - Interception of file tools (`read_file`, `write_to_file`, etc.) accessing sensitive credentials or anchors (`.env`, `settings.yaml`, `id_rsa`, `server.key`).
5. **Security Audit & Compliance Export**:
   - HTTP endpoint `GET /dsh-shadow-auditor/export` producing JSON telemetry records or formatted Markdown Operation Bills.
   - UI export buttons in header.


## 13. Command Guard False-Positive Scope (#56)

- rm -f without a recursive flag is allowed. Any rm option group containing r, including -r, -rf, -fr, and split flags, remains blocked.
- Secret and environment write checks run independently on commands separated by semicolon, &&, ||, pipe, and newlines. Quoted or escaped separators do not split the text.
- Reading settings.yaml with grep, cat, or sed without -i is allowed. Redirection, tee, and in-place edits targeting protected files remain blocked.
- This change does not alter network exfiltration, destructive SQL, service control, protected Git operations, device writes, or workspace escape rules.

## 14. Native DSH Design Tokens & Route Security (#49, #52, #55)

- **Strict Theme Variable Conformance**:
  - All hex colors and raw `rgba(...)` instances in `lib/client.js` are replaced with native DSH CSS custom properties:
    - Success states: `var(--dsw-alias-state-success-primary)` and `color-mix(in srgb, var(--dsw-alias-state-success-primary) 8%, transparent)`.
    - Warning states: `var(--dsw-alias-state-warning-primary)` and `color-mix(in srgb, var(--dsw-alias-state-warning-primary) 8%, transparent)`.
    - Error / Danger states: `var(--dsw-alias-state-error-primary)` and `color-mix(in srgb, var(--dsw-alias-state-error-primary) 8%, transparent)`.
    - Brand / Action states: `var(--dsw-alias-state-brand-primary)`.
    - Elevations & Borders: `var(--dsw-alias-shadow-l2)`, `var(--dsw-alias-border-l2)`, `var(--dsw-alias-bg-layer-2)`, `var(--dsw-alias-bg-layer-3)`.
- **HTTP Endpoint Security & Method Restrictions**:
  - All audit endpoints (`/dsh-shadow-auditor/audit`, `/events`, `/export`) strictly enforce HTTP `GET`/`HEAD` methods, responding with `405 Method Not Allowed` on other verbs.
  - Fail-closed caller verification via `isTrustedRequest` validates Loopback IP, `sec-fetch-site: same-origin`, Bearer auth, or valid session cookie. Untrusted callers receive `403 Forbidden`.
  - Exported configuration data is sanitized via `sanitizeExportConfig` to prevent exposure of internal or sensitive patterns.
- **Client Locale Lifecycle**:
  - UI locale dictionaries (`en` and `zh`) are registered inside `ctx.effect` with an explicit undo disposer for clean re-mount and hot-reload behavior.


## 15. Export Hygiene and Audit Record Visibility (#54, #60)

- **Diff Gate vs. Full File Inspection (`scanFileContent`)**:
  - `scanFileContent` in `lib/diff-gate/gate.js` is wired directly into production write guards (`lib/index.js`). Non-diff plain text file write payloads are evaluated through `scanFileContent` while patch diffs run through `scanDiff`, guaranteeing secret scanning, SAST, and prompt injection detection on all write surfaces.
- **Dead Export Purge (`isTrustedReadRequest`)**:
  - Unused dead export `isTrustedReadRequest` in `lib/updater.js` removed; read endpoints use the canonical `isTrustedRequest` helper.
- **Audit Persistence Visibility & Error Handling**:
  - `AuditRecorder` tracks `recordErrors` and `unreadableCount`, surfaced via `recorder.getStats()`.
  - Failed `record()` executions are explicitly caught and logged to `logger.warn`, preventing silent audit loss.
  - All intentional empty suppressions in cleanup/unregistration paths carry explicit `/* intentional: best-effort ... */` code annotations.

## 16. Audit Stabilization & Hardening Architecture (#168-#183)

### 16.1 Config Unwrapping & Volatile Box Preservation (#169, #180, #183)
- **Unwrap Order**: To prevent `DataCloneError: () => current could not be cloned` from Schemastery Volatile boxes, configuration is unwrapped via `plainConfig` prior to `structuredClone`, following `Config(structuredClone(plainConfig(src)))`.
- **Single Assignment**: Removed dead initial `getConfig` assignment in `lib/index.js`, maintaining a resilient fallback `readConfig` function that survives box deserialization.

### 16.2 Bounded Retention & Dynamic Size Configuration (#168, #170)
- **Safe Numeric Parsing**: `AuditRecorder` strictly converts `maxFileSizeMb` and `retentionDays` using `Number()` with safe positive fallbacks (50 MB, 30 days), preventing `NaN` evaluation on `??` operator against Volatile boxes.
- **Dynamic Reconfiguration**: Added `recorder.updateConfig({ maxFileSizeMb, retentionDays })` executed on `loader/volatile-update` events, ensuring live changes from UI cards apply immediately to disk retention logic without service restart.

### 16.3 Zero-Leakage Invariant in Scanner & Findings Evidence (#171, #172)
- **Sanitized Diff Findings**: Removed raw cleartext `raw: val.slice(0, 80)` attribute from `scanSecrets` hits in `lib/guards/secrets.js`.
- **Masked SAST & Prompt-Injection Evidence**: Hardcoded passwords (`SAST-HARDCODED-PASS-001`) and embedded tokens in `lib/diff-gate/sast.js` and `prompt-injection.js` are redacted in the generated `evidence` line, guaranteeing that no plaintext secrets leak into persistent JSONL or `/audit` HTTP output.

### 16.4 Precise Tool Matching & False-Positive Elimination (#173)
- Replaced broad substring matching (`name.includes('file')`, `name.includes('write')`) with strict regex matching (`isCommandTool`, `isFileReadTool`, `isFileWriteTool`).
- Tools such as `profile`, `list_fs`, `rewrite` are excluded from false-positive interception.

### 16.5 Safe Regex Compilation & ReDoS Guard (#175)
- User-supplied patterns in `customBlockedCommands` and `sensitivePathPatterns` are validated and cached in an LRU Map via `getSafeRegExp`.
- Patterns exceeding 256 characters or containing catastrophic nested quantifiers are rejected with debug diagnostics.

### 16.6 Memory-Bounded Log Consumption & Inverted Turn Filter Fix (#174, #176, #69)
- `AuditRecorder.readAll(options)` bounds memory consumption via `maxRecords` and stream-level `sessionId` filtering.
- `buildBill` filters by `since` and `turnEnds` prior to applying `limit` slicing. The turn window filter evaluates both in-flight turns (`time > lastEnd`) and completed turns (`prevEnd < time <= lastEnd`).

### 16.7 HTTP Route Decoupling & Façade Hygiene (#177, #178, #179, #182)
- Extracted HTTP routes (`/dsh-shadow-auditor/audit`, `/events`, `/export`) and trusted request verifiers into `lib/routes.js`, reducing `lib/index.js` to strictly < 500 lines.
- `/events` and `/export` query parameters (`limit`) are clamped against `NaN` with `[1, 200]` and `[1, 5000]` boundaries. Uncaught errors in `/export` return sanitized `{ error: 'Failed to generate audit export' }` rather than leaking internal exception messages.
- Removed duplicated `debugFailure` method definition in `AuditRecorder`.

## 17. Command Guard Hardening & Evasion Defense (#68, #81, #82, #83, #106, #107)

### 17.1 Zero-Width & Homoglyph Normalization (#82)
- **Fast-path Exit**: Pure printable ASCII strings bypass normalization with zero allocation overhead.
- **Invisible Character Stripping**: Strips zero-width characters and directional marks (`\u200B`–`\u200D`, `\uFEFF`, `\u2060`, `\u00AD`, `\u200E`, `\u200F`, `\u202A`–`\u202E`).
- **Fullwidth Conversion**: Maps fullwidth ASCII (`\uFF01`–`\uFF5E`) and fullwidth spaces (`\u3000`) to standard ASCII characters.
- **Homoglyph Transliteration**: Normalizes Cyrillic, Greek, and other visual lookalikes to Latin equivalents (e.g., Cyrillic a, c, e, o, p, x, y to Latin equivalents) without introducing raw Cyrillic literals in `lib/` (using Unicode escape sequences).

### 17.2 Hidden Base64 Payload Inspection (#83)
- **Payload Extraction**: Detects Base64 tokens in shell arguments (PowerShell `-EncodedCommand` / `-enc`, `base64 -d`, `openssl enc -d -base64`, `b64decode()`, and generic Base64 tokens).
- **Safe Bounded In-Memory Decoding**: Decodes candidate tokens (up to 4 tokens per command, 16–4096 bytes) with UTF-8 and UTF-16LE validation.
- **Recursive Inspection**: Non-recursive subscan (`_isSubscan: true`) passes decoded payloads to `findDangerous()`, detecting nested destructive commands or exfiltration and tagging them as `(hidden in base64 payload)`.

### 17.3 Cross-Platform PowerShell & cmd.exe Syntax Analysis (#106)
- **PowerShell Cmdlets & Aliases**: Supports `Remove-Item` and aliases (`ri`, `rmdir`, `rd`, `erase`, `del`) along with parameters (`-Recurse`, `-r`, `-Force`, `-Path`, `-LiteralPath`).
- **Windows cmd.exe**: Supports `rd /s /q`, `rmdir /s /q`, `del /s /f`, and `erase /s`.
- **Process Termination & System Commands**: Expands `DANGEROUS_PATTERNS` to cover Windows `Stop-Process`, `spps`, `taskkill /f`, and `reg delete ... /f`.

### 17.4 Static Environment Variable Expansion for Path Targets (#107)
- **`resolveEnvToken(token)`**: Recursively expands `~`, `$HOME`, `%USERPROFILE%`, `%TEMP%`, `%APPDATA%`, `%LOCALAPPDATA%`, `$env:VAR`, and `${VAR}` into canonical filesystem paths before performing workspace and protected system prefix checks.
- **Prefix Guard Enforcement**: Unconditionally blocks destructive commands targeting `$HOME/.dsh`, `%USERPROFILE%/.ssh`, or `%TEMP%/dsh-subprocess-*`.

### 17.5 Embedded URL Credentials Masking & Interception (#81)
- **Redaction Invariant**: `lib/redact.js` masks embedded credentials in URLs (`https://user:password@host/path`) to `https://***:***@host/path` across all audit records and evidence.
- **Guard Interception**: `findDangerous()` detects embedded URL credentials, permitting original command execution while dispatching non-blocking security alerts and sanitized audit logs.

### 17.6 Single-Pass Stage Partitioning & Regex Caching (#68)
- **Skip Redundant Pass**: If `segments.length <= 1`, per-stage checks are omitted since the full-command pass already evaluated all patterns.
- **Global vs. Stage Separation**: Global rules (`checkWorkspaceEscape`, `checkProtectedForcePush`) execute once on the composite command rather than repeating per pipeline segment.
- **Custom Pattern Caching**: Pre-compiles and caches custom regex blocklists using `getSafeRegExp` LRU cache.

## 18. Lifecycle Hooks & Interception Engine (#108, #109, #110, #111, #124, #125)

### 18.1 Guaranteed Priority Hook Registration via `prepend` (#125)
- All security-critical lifecycle event listeners (`tools/guard`, `tools/pre-execute`, `tools/post-execute`, `agent/pre-step`) are registered with `{ prepend: true }`.
- Guarantees execution at the head of the Cordis handler pipeline before third-party extension handlers execute.

### 18.2 Unconditional Critical Threat Blocking (`secretBlockCritical`) (#124)
- Introducing `secretBlockCritical: boolean` (default: `true`) in plugin configuration schema.
- When enabled, high-severity destructive system commands (e.g. root filesystem destruction, disk formatting) and critical credential leaks unconditionally trigger a hard block (`status: blocked`), completely bypassing lenient audit-only modes (`shellGuardMode: 'audit_only'`, `diffGateMode: 'warning'`).

### 18.3 DSH User Approval Integration & `ask` Mode (#108)
- On suspicious commands or elevated risks where `shellGuardMode` or `approvalMode` is configured for user interactive confirmation, returns `{ kind: 'ask', reason, displayReason }` in `tools/pre-execute`.
- Seamlessly interoperates with `ctx.approval` (`ApprovalService`) if available, presenting an interactive authorization prompt before dispatch.

### 18.4 Multi-Surface Lifecycle Interception Architecture (#109)
- Comprehensive multi-surface coverage spanning all four operational boundaries:
  1. `agent/pre-step`: Inspects user prompt payloads before LLM step execution.
  2. `tools/pre-execute` / `tools.guard`: Validates tool dispatch and command parameters.
  3. `tools/post-execute`: Sanitizes execution outcomes and command outputs.
  4. `tools/result`: Lossless persistent telemetry and risk evaluation tracking.

### 18.5 Pre-Filtering Incoming User Prompts (`agent/pre-step`) (#110)
- Scans incoming message content blocks on `agent/pre-step` for prompt-injection, adversarial jailbreaks, and system override attempts.
- Rejection halts execution early (`{ kind: 'reject' }`), preventing adversarial payloads from entering model context.

### 18.6 Tool Result Sanitization & Output Redaction (`tools/post-execute`) (#111)
- Intercepts raw tool outputs in `tools/post-execute`.
- Inspects text content blocks for exposed high-entropy secrets and sensitive infrastructure tokens.
- Automatically redacts identified secrets using `maskSecret()` before model context ingestion, returning `{ kind: 'accept', content: sanitizedBlocks }`.

## 19. Reversible Masking & Secret Placeholder Engine (#126–#129, #132–#136)

### 19.1 Reversible PII & Secret Stripping (`Stripper`) (#126)
- Instead of irreversible asterisk redacting (`***`), sensitive entities (API keys, tokens, emails, phone numbers, IP addresses, credentials) are replaced with structured placeholders `<TYPE_N>` (e.g. `<KEY_1>`, `<EMAIL_1>`, `<IP_1>`).
- Maintains an in-memory session restoration table `{ placeholder: original }`.
- Method `restore(text)` maps placeholders back to original values without side effects.

### 19.2 Monotonic Placeholder Numbering with Value Reuse (#127)
- Placeholders are monotonically generated per entity type within a session.
- Identical original values encountered across multiple steps or messages reuse the existing placeholder (`<EMAIL_1>`), preserving co-reference and conversational context for LLMs.

### 19.3 Collision-Free Demasking by Descending Placeholder Length (#128)
- In `restore(text)`, placeholder substitutions are executed in strictly descending order of placeholder string length (`b.length - a.length || b.localeCompare(a)`).
- Eliminates prefix collision vulnerabilities where shorter identifiers (e.g. `<KEY_1>`) could corrupt longer sibling placeholders (e.g. `<KEY_10>`).

### 19.4 Overlap Resolution Algorithm (`resolveOverlaps`) (#129)
- Matches from multi-pattern detection passes are sorted by `start` offset (ascending), followed by `score` (descending), and span length (descending).
- Overlapping intervals are safely resolved by discarding colliding lower-priority/lower-score matches, preserving text integrity.

### 19.5 Persistent Storage Domain Integration (`storageDomain`) (#132, #133, #134, #233)
- Session restoration mappings are persisted via DSH `ctx.storageDomain` under the `'dsh_shadow_auditor'` namespace and `'sessions'` table when available (#132, #233).
- Uses official DSH `storageDomain.open(spec)` contract supporting both table-level KV APIs (`domain.table('sessions')`) and legacy/mock KV interfaces (#233).
- Dynamically binds via Cordis `ctx.inject(['storageDomain'], ...)` to upgrade in-memory sessions without loss when `storageDomain` resolves asynchronously (#233).
- When `storageDomain` is absent, degrades smoothly to transient in-memory storage with diagnostic logging restricted to `debug` level, eliminating spurious startup warnings in production journals (#133, #233).
- Lifecycle cleanup tracking (`domainPromise`) prevents unhandled rejections and resource leaks during rapid plugin unloads (#134).

### 19.6 Session Log Cleanliness Invariant (#135)
- Cleartext secrets and PII are strictly prohibited from entering session JSONL logs, event streams, or model prompt payloads.
- Telemetry captures only masked forms; originals reside solely in the isolated local restoration vault.

### 19.7 Session Demasking Command (`/shadow-auditor restore`) (#136)
- Provides authorized local console inspection via `/shadow-auditor restore <text>`, substituting session-scoped placeholders back to original cleartext for debugging and auditing.

## 20. Architecture Contract & Security Guarantees (#150, #209)

### 20.1 Four Interception Surfaces
The plugin enforces multi-layered defense-in-depth across 4 orthogonal execution surfaces:
1. **Tool Pre-Execution Guard (`tools/pre-execute` / `registerToolsGuard`)**:
   - Intercepts shell and command execution (`bash`, `sh`, `terminal`, `exec`, `run_command`, `*_exec`, and any tool receiving command/script arguments).
   - Detects destructive commands (`rm -rf`, `mkfs`, `kill`), hidden base64 payloads (including UTF-16LE PowerShell `-EncodedCommand`), exfiltration pipes, and sensitive credential modifications.
   - Enforces fail-safe posture: in `enforce` mode, exceptions in guard logic return `{ kind: 'deny' }` or alert rather than failing open.
2. **Pre-Step Prompt Shield (`agent/pre-step`)**:
   - Analyzes incoming user messages and context turns before model submission.
   - Shields against prompt-injection, adversarial instruction overrides, and jailbreak attempts using multi-keyword Aho-Corasick automaton and heuristic scoring.
3. **Tool Output Sanitizer (`tools/post-execute`)**:
   - Inspects outgoing tool execution results before model context ingestion.
   - Automatically sanitizes and masks leaked high-entropy API keys, private tokens, and credentials, preserving result semantics while neutralizing exfiltration vectors.
4. **Code-Security Diff Gate (`scanDiff` / `scanFileContent`)**:
   - Performs two-phase static analysis (Aho-Corasick static needle search followed by targeted AST/regex evaluation) on code modifications and file patches.
   - Flags SQL injection, dynamic command execution (`eval`), path traversal, and hardcoded provider secrets with Shannon entropy validation.

### 20.2 Zero-Leak Invariant
- **Safe MatchInfo Contract**: All finding structures (`MatchInfo`, `DetectionEvent`, `createFinding`) strictly store only `safeSnippet` (edge-truncated masks e.g. `sk****90`), offset indices, and rule identifiers.
- **Zero Cleartext In Storage**: Raw plaintext secrets and credentials are never persisted to disk JSONL archives, memory ring buffers (`AuditRecorder`), diagnostic error stacks, or client telemetry feeds.
- **Vault Isolation**: Cleartext mappings reside solely within transient memory or the isolated `storageDomain` vault, restored exclusively on authorized explicit demand.

### 20.3 Data Flow Architecture

```mermaid
graph TD
    UserPrompt["User Prompt / Turn"] --> PreStepHook["1. agent/pre-step Hook"]
    PreStepHook -->|Prompt Injection Check| ModelContext["LLM Context Window"]
    
    ModelContext --> ToolCall["Agent Tool Call"]
    ToolCall --> PreExecHook["2. tools/pre-execute Guard"]
    PreExecHook -->|Safe & Validated| ToolExecution["Host Tool Execution"]
    PreExecHook -->|Destructive / Dangerous| BlockDeny["Deny / Ask Approval"]
    
    ToolExecution --> PostExecHook["3. tools/post-execute Sanitizer"]
    PostExecHook -->|Mask Raw Secrets| ModelContext
    
    FileDiff["Code Patch / Unified Diff"] --> DiffGate["4. Diff Gate Two-Phase Scanner"]
    DiffGate -->|Block / Warning Finding| AuditRecorder["AuditRecorder (Ring Buffer & JSONL)"]
    
    AuditRecorder --> StorageDomain["DSH Storage Domain / Memory Vault"]
```

### 20.4 Release Hygiene & Integrity Standards
- **Zero Cyrillic in Engine**: `lib/` must strictly maintain zero Cyrillic literals (`git grep -P '[\x{0400}-\x{04FF}]' lib/` = 0).
- **Zero External Runtime Dependencies**: All modules in `lib/` rely solely on native `node:*` APIs for instant offline testing and predictable reproducibility.
- **Bounded Plugin Core**: `lib/index.js` strictly bounded below 500 lines.
- **Artifact Quarantine**: All production builds `.tgz` are archived into `/mnt/external/Project/DEV/.artifacts-cache/`.

## 21. Configurable Header Shield Indicator (#225)

### 21.1 Architectural Rationale
- The chat header security shield (`AuditShieldChip`) mounted on `conversation.session.header.utilities` provides at-a-glance visibility into runtime security posture (green/yellow/red).
- In dense multi-plugin workspaces, users require the ability to toggle header chips without disabling actual auditing, background guard protections, diff-gate scanning, or approval dialog security badges (`enableAuditBadge`).

### 21.2 Configuration & Persistence Contract
- **Schema Field**: `enableHeaderShield` (Boolean, default `true`, volatile).
- **Decoupled Protection**: Disabling `enableHeaderShield` removes only the header chip element (`returns null`). All backend guards, Diff Gate, SAST scanner, and approval badges remain strictly active.
- **Instant Reactive Sync**: UI checkbox dispatches `sa-header-shield-change` custom window event and persists state in `localStorage` under `dsh_sa_header_shield`, achieving zero-flash unmounting and cross-view synchronization without server restarts.
- **Persistence Across Restarts**: Backed by DSH `ctx.settings.subscribe` and `scope.set('enableHeaderShield', val)` in the plugin settings form (`dsh-shadow-auditor`).

## 22. Outbound Machine-Leaving Operation Protection & Ancestor Crawl Safe Resolution (#220, #221)

### 22.1 Outbound Machine-Leaving Operations (`MACHINE_LEAVING_SHAPES`) (#220)
- **Problem**: Destructive command patterns catch `rm -rf`, DB drop, or reverse shells, but autonomous agent tools could still perform unprompted external mutations that leave the local machine (e.g. `git push`, `npm publish`, `docker push`, `terraform apply`, `aws s3 cp`, `curl -X POST`, `ssh`).
- **Detection Engine**: `looksMachineLeaving(command)` and `findMachineLeaving(command)` inspect execution segments against `MACHINE_LEAVING_SHAPES` patterns without LLM token cost.
- **Configurable Action Matrix**: `machineLeavingAction` supports 4 policy states:
  - `block`: Immediately denies command execution with descriptive error.
  - `review`: Escalates tool call to require explicit user approval (`ask`).
  - `warn`: Allows command execution while recording a `machine-leaving-operation` audit event and setting a yellow audit indicator.
  - `ignore`: Passes command through to subsequent checks with zero overhead.

### 22.2 Safe Symlink Resolution via Ancestor Crawl (`realpathSafe`) (#221)
- **Problem**: When tools create or write files that do not yet exist on disk, raw `realpathSync` fails with `ENOENT`, while naive `path.resolve` fails to detect symlinks in parent directories, permitting sandbox escape.
- **Algorithm**: `realpathSafe(targetPath)` recursively climbs parent directories (`path.dirname`) until reaching the nearest existing ancestor, resolves its canonical filesystem `realpathSync`, and re-attaches the trailing descendant segment.
- **Trust Boundary Verification**: `isInsideTrusted(path, roots, base)` proves that canonical targets lie strictly inside authorized workspace roots, preventing symlink directory traversal escape.

## 23. Circuit Breaker Loop Protection & Action Reshaping Denial Echo (#222, #224)

### 23.1 Circuit Breaker State Machine (`CircuitBreaker`) (#222)
- **Problem**: When guard denials occur repeatedly, autonomous agent loops frequently hallucinate syntax permutations of the exact same forbidden command, rapidly burning context tokens and spamming audit logs.
- **State Machine Architecture**: `CircuitBreaker` maintains per-session counters (`consecutive` and `total` denials) alongside `tripped` status.
- **Threshold Tripping**:
  - `breakerConsecutive` (default 3): trips breaker immediately when 3 consecutive denials occur without an intervening successful/permitted operation.
  - `breakerTotal` (default 20): trips breaker if cumulative denials across the session reach threshold.
- **Runtime Enforce**: When tripped, guards immediately halt execution before evaluating tool arguments or regexes, logging an audit event with tag `breaker-tripped` and returning a definitive lock notification.
- **Resume Mechanism**: `breaker.resume(sessionId)` unlocks execution, clearing consecutive counters and tripped state after human intervention.

### 23.2 Action Reshaping & Intent Echo (`formatGuardDenial`) (#224)
- **Problem**: Monolithic denial strings (`Command blocked`) give the model no structured context or guidance, leading to blind retry attempts.
- **Denial Generator Contract**: `formatGuardDenial(category, reason, modelExplanation, options)` structures feedback into four explicit semantic layers:
  1. **Header & Category**: High-visibility emoji badge and category (`destructive-command`, `machine-leaving`, `path-escape`, `sensitive-write`, `secret-leak`, `circuit-breaker`).
  2. **Reason**: Concrete explanation identifying the dangerous pattern or target.
  3. **Model Intent Echo**: Extracts model rationale from arguments (`explanation`, `reason`, `justification`, `intent`) and echoes back: `Model Intent: "..."`.
  4. **Actionable Guidance**: Contextual guidance directing the model to non-destructive inspection (dry-run, explain) or requiring explicit user confirmation instead of repeating the denied action.
  5. **Breaker Status Notice**: When the circuit breaker is tripped, injects the prominent warning requiring user guidance before automated retries resume.

## 24. Configuration Defaults Expansion ($defaults) (#223)

### 24.1 Architectural Rationale
- When configuring plugin security rules or path exclusions in `cordis.patch.yml`, passing a custom array previously replaced the built-in defaults entirely.
- In order to add a single custom sensitive path or rule, users were forced to duplicate the entire upstream catalog into their local configuration, breaking whenever upstream defaults were expanded or updated.

### 24.2 Token Expansion Semantics (`expandDefaults`)
- **Token**: Special string literal `"$defaults"` inside an array or multiline/comma-separated string.
- **In-Place Expansion**: If `"$defaults"` is present, it expands into the complete built-in default array at the exact specified position, allowing custom rules before or after defaults (e.g. `["pre-rule", "$defaults", "post-rule"]`).
- **Explicit Override**: If `"$defaults"` is omitted, the user list acts as an explicit override replacing default items. An empty array `[]` completely clears the list.
- **Deduplication & Order Preservation**: Merged items preserve the order of their first appearance without duplicate entries.
- **Integrated Config Surfaces**: `resolveConfig` automatically applies `expandDefaults` across `rules`, `ignoredPatterns`, `customBlockedCommands`, and `sensitivePathPatterns`.

## 25. Release Artifact & Package Hygiene (#237)

### 25.1 Zero Stray Tarballs in Source Root
- Release archives (`*.tgz`) must never be placed or left in the source checkout root.
- Automated release packing targets external cache (`/mnt/external/Project/DEV/.artifacts-cache/` or `--pack-destination /tmp`).
- `scripts/clean-pack.mjs` executes automatically during `prepack` to sanitize accidental build junk (`.tgz`, `.tar`, `.tmp`, `.bak`).

### 25.2 Automated Package Size & Integrity Gate (`scripts/pack-check.mjs`)
- Executed on every `npm test` run before unit test suite execution.
- Enforces hard block limit: no file within the distributed tarball may exceed 262,144 bytes (`BLOCK_LIMIT`).
- Enforces warning threshold at 250 KB (`WARN_LIMIT`).
- Fails the test suite immediately if any `.tgz` exists in the repository root.

## Session mask hydration and diff cache (#243, #244)

- Every `StripperRegistry` tracks the first restore per session (`startHydration`). `ensureHydrated(sessionId)`
  resolves to `{ ok, error }`, never rejects, and logs a failed restore once.
- `agent/pre-step`, `tools/post-execute` and `/shadow-auditor restore` await `ensureHydrated()` before masking,
  so a placeholder created before the restore cannot collide with the stored map.
- Audit-record and client-fetch failures are logged; background writes never vanish silently.
- The diff-scan cache identity follows the installed package version (`setRulesetVersion(packageVersion())`),
  settings changes call `clearDiffScanCache()`, and `/dsh-shadow-auditor/audit` reports `diffCacheSize`.
- Risk bucketing uses `isBorderlineScore()`; the 40–79 range is the single definition of "borderline".

## Module layout (#245)

- `lib/guards/command.js` is the facade: `findDangerous`, `checkStage` and the guard checks. Rule tables live in
  `guards/command/patterns.js`; containment in `paths.js`; guarded regex in `regex-safety.js`; unicode
  normalisation in `normalize.js`; URL/base64 inspection in `url-creds.js`; machine-leaving shapes in
  `machine-leaving.js`.
- `lib/system-audit.js` orchestrates collectors from `lib/system/*`; each collector owns one audit scope.
- No server module exceeds 800 lines; `lib/client.js` is the only agreed exemption.

## Доступ к журналу аудита (#249)

Токен больше не читается из `ctx.webServer.token`: такого члена у сервиса веб-сервера нет ни в 0.2.x, ни в 0.3.x, поэтому сравнение шло с `undefined` и токен-путь был мёртв, а ошибка не диагностировалась.

Осознанное решение:

- **локальный доступ** — `/dsh-shadow-auditor/audit`, `/events`, `/export` доступны процессам на loopback при `Sec-Fetch-Site: same-origin`; это контур доверия ядра, а не аутентификация;
- **удалённый доступ** — только с bearer/cookie-токеном из `DSH_AUTH_TOKEN` (или legacy `DSH_TOKEN`); при заданном токене удалённый запрос с верным токеном допускается;
- **без токена** — удалённый вызов отклоняется; плагин пишет однократное предупреждение, что токен-путь недоступен, а не деградирует молча;
- cross-site отклоняется всегда.

Тесты: `test/token-trust.test.mjs` (с токеном / без токена / loopback / LAN / cross-site).