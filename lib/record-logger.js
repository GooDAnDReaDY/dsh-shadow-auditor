/**
 * @file record-logger.js
 * Shared logger for background audit writes that no caller awaits (#243).
 */

let logger = null;

export function setRecordLogger(next) {
  logger = next || null;
}

export function getRecordLogger() {
  return logger;
}
