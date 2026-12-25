/**
 * DEFENDER - Safe Bounded URL Decoder (Local, Phase 2)
 *
 * Decodes percent-encoded strings with strict pass and length limits
 * to prevent resource exhaustion while exposing nested redirect URLs.
 */

const MAX_DECODE_LENGTH = 2048;

/**
 * Decodes a percent-encoded string up to `maxPasses` times safely.
 *
 * @param {string} input
 * @param {number} [maxPasses=2]
 * @returns {{ decoded: string, passes: number, hasDoubleEncoding: boolean }}
 */
export function decodePercentSafely(input, maxPasses = 2) {
  if (typeof input !== "string" || !input) {
    return { decoded: "", passes: 0, hasDoubleEncoding: false };
  }

  const bounded = input.slice(0, MAX_DECODE_LENGTH);
  const hasDoubleEncoding = /%25[0-9a-fA-F]{2}/.test(bounded);

  let current = bounded;
  let passes = 0;

  for (let i = 0; i < maxPasses; i++) {
    try {
      const next = decodeURIComponent(current);
      if (next === current) {
        break;
      }
      current = next;
      passes += 1;
    } catch {
      break;
    }
  }

  return { decoded: current, passes, hasDoubleEncoding };
}
