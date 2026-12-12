/**
 * @file normalize.js
 * Unicode normalisation for homoglyph and zero-width evasion (#245).
 */

const ZERO_WIDTH_RE = /[\u200B-\u200D\uFEFF\u2060\u00AD\u200E\u200F\u202A-\u202E]/g;

// Homoglyphs map to Latin ASCII (all keys escaped to maintain zero Cyrillic literals invariant in lib/)
const HOMOGLYPH_MAP = {
  '\u0430': 'a', '\u0441': 'c', '\u0435': 'e', '\u043E': 'o', '\u0440': 'p',
  '\u0445': 'x', '\u0443': 'y', '\u0456': 'i', '\u0458': 'j', '\u0455': 's',
  '\u043A': 'k', '\u043C': 'm', '\u0442': 't', '\u0432': 'v', '\u043D': 'n',
  '\u0431': 'b', '\u0434': 'd', '\u0451': 'e', '\u0444': 'f',
  '\u0410': 'A', '\u0421': 'C', '\u0415': 'E', '\u041E': 'O', '\u0420': 'P',
  '\u0425': 'X', '\u0423': 'Y', '\u0406': 'I', '\u0408': 'J', '\u0405': 'S',
  '\u041A': 'K', '\u041C': 'M', '\u0422': 'T', '\u0412': 'B', '\u041D': 'H',
  '\u0411': 'B', '\u0414': 'D', '\u0401': 'E', '\u0424': 'F',
  '\u03B1': 'a', '\u0391': 'A',
  '\u03B2': 'b', '\u0392': 'B',
  '\u03BF': 'o', '\u039F': 'O',
  '\u03C1': 'p', '\u03A1': 'P',
  '\u03BD': 'v', '\u039D': 'N',
  '\u03C4': 't', '\u03A4': 'T',
};

/**
 * Normalizes command text by stripping zero-width characters,
 * converting fullwidth ASCII, and transliterating visual homoglyphs (#82).
 */
export function normalizeForScan(str) {
  if (typeof str !== 'string' || !str) return '';
  if (!/[^\x20-\x7E\t\r\n]/.test(str)) {
    return str;
  }
  let out = str.replace(ZERO_WIDTH_RE, '').replace(/\u3000/g, ' ');
  let res = '';
  for (let i = 0; i < out.length; i++) {
    const code = out.charCodeAt(i);
    if (code >= 0xFF01 && code <= 0xFF5E) {
      res += String.fromCharCode(code - 0xFEE0);
    } else {
      const char = out[i];
      res += HOMOGLYPH_MAP[char] || char;
    }
  }
  return res;
}

// Embedded URL credentials detection (#81)
