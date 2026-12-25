/**
 * DEFENDER - Unicode Confusables & Script Detection (Local, Phase 2)
 *
 * Maps common Cyrillic and Greek homoglyphs to their ASCII look-alikes
 * and classifies Unicode scripts per label to detect mixed-script
 * homograph attacks without flagging legitimate single-script IDNs.
 */

export const CONFUSABLE_CHAR_MAP = Object.freeze({
  // Cyrillic look-alikes
  "\u0430": "a", // а
  "\u0435": "e", // е
  "\u0456": "i", // і
  "\u0458": "j", // ј
  "\u043e": "o", // о
  "\u0440": "p", // р
  "\u0441": "c", // с
  "\u0443": "y", // у
  "\u0445": "x", // х
  "\u0455": "s", // ѕ
  "\u04bb": "h", // һ
  "\u0501": "d", // ԁ
  "\u051b": "q", // ԛ
  "\u051d": "w", // ԝ
  "\u0410": "a", // А
  "\u0412": "b", // В
  "\u0415": "e", // Е
  "\u041a": "k", // К
  "\u041c": "m", // М
  "\u041d": "h", // Н
  "\u041e": "o", // О
  "\u0420": "p", // Р
  "\u0421": "c", // С
  "\u0422": "t", // Т
  "\u0425": "x", // Х
  // Greek look-alikes
  "\u03b1": "a", // α
  "\u03b5": "e", // ε
  "\u03b9": "i", // ι
  "\u03bf": "o", // ο
  "\u03c1": "p", // ρ
  "\u03c2": "c", // ς
  "\u03c4": "t", // τ
  "\u03c5": "u", // υ
  "\u03c7": "x", // χ
  "\u03bd": "v", // ν
  "\u03ba": "k", // κ
  "\u03b7": "n", // η
  // Extended Latin & IPA look-alikes
  "\u0131": "i", // ı (dotless i)
  "\u0142": "l", // ł
  "\u00f8": "o", // ø
  "\u04cf": "l", // ӏ (Cyrillic palochka)
  "\u0261": "g", // ɡ
  "\u0251": "a"  // ɑ
});

/**
 * Classifies a single character's script family for domain label analysis.
 * Digits and hyphens are treated as "common" (neutral).
 *
 * @param {number} codePoint
 * @returns {string}
 */
function classifyCodePointScript(codePoint) {
  if ((codePoint >= 0x30 && codePoint <= 0x39) || codePoint === 0x2d) {
    return "common";
  }
  if (
    (codePoint >= 0x41 && codePoint <= 0x5a) ||
    (codePoint >= 0x61 && codePoint <= 0x7a) ||
    (codePoint >= 0x00c0 && codePoint <= 0x024f)
  ) {
    return "Latin";
  }
  if (codePoint >= 0x0400 && codePoint <= 0x052f) {
    return "Cyrillic";
  }
  if (codePoint >= 0x0370 && codePoint <= 0x03ff) {
    return "Greek";
  }
  if (codePoint >= 0x0600 && codePoint <= 0x06ff) {
    return "Arabic";
  }
  if (codePoint >= 0x4e00 && codePoint <= 0x9fff) {
    return "Han";
  }
  if (codePoint >= 0x3040 && codePoint <= 0x30ff) {
    return "Japanese";
  }
  if (codePoint >= 0xac00 && codePoint <= 0xd7af) {
    return "Hangul";
  }
  return "Other";
}

/**
 * Returns the set of distinct alphabetic scripts present in a domain label.
 *
 * @param {string} label
 * @returns {string[]}
 */
export function detectLabelScripts(label) {
  const scripts = new Set();
  for (const ch of label) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;
    const script = classifyCodePointScript(cp);
    if (script !== "common") {
      scripts.add(script);
    }
  }
  return Array.from(scripts);
}

/**
 * Converts a Unicode label into a lowercase ASCII skeleton by normalizing
 * combining diacritical marks (NFD) and replacing known confusable characters.
 * Unrelated scripts (e.g. Han, Hangul, Arabic) are left untouched.
 *
 * @param {string} label
 * @returns {string}
 */
export function toAsciiSkeleton(label) {
  if (typeof label !== "string" || !label) {
    return "";
  }
  const stripped = label.normalize("NFD").replace(/[\u0300-\u036f]/g, "");
  let out = "";
  for (const ch of stripped.toLowerCase()) {
    out += CONFUSABLE_CHAR_MAP[ch] || ch;
  }
  return out;
}
