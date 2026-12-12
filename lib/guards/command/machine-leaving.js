/**
 * @file machine-leaving.js
 * Detection of commands that move data off the machine (#245).
 */

import { MACHINE_LEAVING_SHAPES } from './patterns.js';

export function looksMachineLeaving(text) {
  if (typeof text !== 'string' || !text.trim()) return false;
  return MACHINE_LEAVING_SHAPES.some((re) => re.test(text));
}

/**
 * Finds the first matching machine-leaving operation pattern (#220).
 * @param {string} text
 * @returns {{ id: string, label: string, match: string } | null}
 */
export function findMachineLeaving(text) {
  if (typeof text !== 'string' || !text.trim()) return null;
  for (const re of MACHINE_LEAVING_SHAPES) {
    re.lastIndex = 0;
    const m = re.exec(text);
    if (m) {
      return {
        id: 'machine-leaving-operation',
        label: 'machine-leaving operation',
        match: m[0].slice(0, 160)
      };
    }
  }
  return null;
}

/**
 * Resolves symlinks safely with ancestor crawl for nonexistent targets (#221).
 * When targetPath does not exist, walks up ancestor directories until finding
 * an existing realpath, then joins the remaining relative tail.
 * @param {string} p
 * @returns {string}
 */
