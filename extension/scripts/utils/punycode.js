/**
 * DEFENDER - Local RFC 3492 Punycode Decoder (Phase 2)
 *
 * Decodes "xn--" Punycode domain labels back to Unicode locally
 * so homograph and mixed-script checks work on both raw Unicode
 * and Punycode-encoded inputs.
 */

const BASE = 36;
const TMIN = 1;
const TMAX = 26;
const SKEW = 38;
const DAMP = 700;
const INITIAL_BIAS = 72;
const INITIAL_N = 128;
const MAX_LABEL_LENGTH = 256;

function decodeDigit(cp) {
  if (cp >= 0x30 && cp <= 0x39) return cp - 0x30 + 26; // 0-9 -> 26-35
  if (cp >= 0x41 && cp <= 0x5a) return cp - 0x41;      // A-Z -> 0-25
  if (cp >= 0x61 && cp <= 0x7a) return cp - 0x61;      // a-z -> 0-25
  return BASE;
}

function adaptBias(delta, numPoints, firstTime) {
  let d = firstTime ? Math.floor(delta / DAMP) : delta >> 1;
  d += Math.floor(d / numPoints);
  let k = 0;
  while (d > ((BASE - TMIN) * TMAX) >> 1) {
    d = Math.floor(d / (BASE - TMIN));
    k += BASE;
  }
  return k + Math.floor(((BASE - TMIN + 1) * d) / (d + SKEW));
}

/**
 * Decodes a single Punycode label (with or without "xn--" prefix).
 * Returns the original label if it is not Punycode or cannot be decoded.
 *
 * @param {string} label
 * @returns {string}
 */
export function decodePunycodeLabel(label) {
  if (typeof label !== "string" || !label.toLowerCase().startsWith("xn--")) {
    return label;
  }
  if (label.length > MAX_LABEL_LENGTH) {
    return label;
  }

  const input = label.slice(4);
  const output = [];
  let n = INITIAL_N;
  let bias = INITIAL_BIAS;
  let i = 0;

  const basicEnd = input.lastIndexOf("-");
  let index = 0;

  if (basicEnd > 0) {
    for (let j = 0; j < basicEnd; j++) {
      output.push(input.charCodeAt(j));
    }
    index = basicEnd + 1;
  }

  while (index < input.length) {
    const oldi = i;
    let w = 1;
    for (let k = BASE; ; k += BASE) {
      if (index >= input.length) {
        return label;
      }
      const digit = decodeDigit(input.charCodeAt(index++));
      if (digit >= BASE) {
        return label;
      }
      i += digit * w;
      const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
      if (digit < t) {
        break;
      }
      w *= BASE - t;
    }

    const outLen = output.length + 1;
    bias = adaptBias(i - oldi, outLen, oldi === 0);
    n += Math.floor(i / outLen);
    i %= outLen;

    if (n > 0x10ffff) {
      return label;
    }
    output.splice(i, 0, n);
    i++;
  }

  try {
    return String.fromCodePoint(...output);
  } catch {
    return label;
  }
}

/**
 * Decodes all Punycode labels in a hostname.
 *
 * @param {string} hostname
 * @returns {string}
 */
export function decodePunycodeHostname(hostname) {
  if (typeof hostname !== "string" || !hostname) {
    return "";
  }
  return hostname
    .split(".")
    .map((label) => decodePunycodeLabel(label))
    .join(".");
}
