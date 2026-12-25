/**
 * DEFENDER - URL Validator Module
 *
 * Safely parses, validates, and normalizes user-submitted URLs using the
 * browser's built-in WHATWG URL API.
 *
 * Security guarantees:
 * - Never navigates to, fetches, or loads the URL.
 * - Rejects dangerous or non-web schemes (javascript:, data:, file:, etc.).
 * - Avoids fragile regex-only URL parsing.
 */

const ALLOWED_PROTOCOLS = new Set(["http:", "https:"]);
const MAX_URL_LENGTH = 4096;

// Matches an explicit scheme prefix like "https:", "javascript:", "data:", etc.
const EXPLICIT_SCHEME_PATTERN = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;

// Matches IPv4 dotted-quad addresses (after URL API normalization).
const IPV4_PATTERN = /^(?:\d{1,3}\.){3}\d{1,3}$/;

// Matches canonical dotted-quad IPv4 without leading zeros (e.g. "127.0.0.1", not "0177.0.0.1").
const CANONICAL_IPV4_PATTERN = /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/;

// Matches ASCII control characters or embedded whitespace that should not appear in a valid URL.
const CONTROL_OR_WHITESPACE_PATTERN = /[\u0000-\u001F\u007F\s]/;

/**
 * Checks whether a normalized hostname represents a valid IPv4 address.
 *
 * @param {string} hostname
 * @returns {boolean}
 */
function isIPv4Hostname(hostname) {
  if (!IPV4_PATTERN.test(hostname)) {
    return false;
  }
  return hostname.split(".").every((octet) => {
    const num = Number(octet);
    return num >= 0 && num <= 255;
  });
}

/**
 * Checks whether a normalized hostname represents an IPv6 address.
 * The WHATWG URL API wraps IPv6 hostnames in square brackets, e.g. "[::1]".
 *
 * @param {string} hostname
 * @returns {boolean}
 */
function isIPv6Hostname(hostname) {
  return hostname.startsWith("[") && hostname.endsWith("]");
}

/**
 * Checks whether a string contains non-ASCII characters (e.g. Unicode IDN).
 *
 * @param {string} value
 * @returns {boolean}
 */
function containsNonAscii(value) {
  for (let i = 0; i < value.length; i++) {
    if (value.charCodeAt(i) > 127) {
      return true;
    }
  }
  return false;
}

/**
 * Extracts the raw host portion from the input string before Punycode conversion
 * so the analyzer can tell if the user pasted Unicode characters directly.
 *
 * @param {string} rawUrlWithScheme
 * @returns {string}
 */
function extractRawHost(rawUrlWithScheme) {
  const withoutScheme = rawUrlWithScheme.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "");
  const authority = withoutScheme.split(/[/?#]/)[0] || "";
  const atIndex = authority.lastIndexOf("@");
  const hostPort = atIndex !== -1 ? authority.slice(atIndex + 1) : authority;
  // Preserve bracketed IPv6 host if present.
  if (hostPort.startsWith("[")) {
    const closeBracket = hostPort.indexOf("]");
    return closeBracket !== -1 ? hostPort.slice(0, closeBracket + 1) : hostPort;
  }
  return hostPort.split(":")[0] || "";
}

/**
 * Validates and normalizes a URL string.
 *
 * @param {unknown} rawInput - Raw text entered by the user.
 * @returns {object} Validation result with normalized URL metadata or error details.
 */
export function validateUrl(rawInput) {
  if (typeof rawInput !== "string") {
    return {
      valid: false,
      reasonCode: "INVALID_INPUT",
      error: "Please enter a website address."
    };
  }

  const trimmed = rawInput.trim();
  if (!trimmed) {
    return {
      valid: false,
      reasonCode: "EMPTY_INPUT",
      error: "Please enter a website address to check."
    };
  }

  if (trimmed.length > MAX_URL_LENGTH) {
    return {
      valid: false,
      reasonCode: "INPUT_TOO_LONG",
      error: `This web address is too long to safely inspect (maximum ${MAX_URL_LENGTH} characters).`
    };
  }

  if (CONTROL_OR_WHITESPACE_PATTERN.test(trimmed)) {
    return {
      valid: false,
      reasonCode: "MALFORMED_URL",
      error: "The URL contains spaces or invalid characters. Please check and try again."
    };
  }

  // If the user omitted "https://" (e.g. "example.com"), safely assume https://
  // only when there is no explicit scheme prefix.
  const hasExplicitScheme = EXPLICIT_SCHEME_PATTERN.test(trimmed);
  const assumedScheme = !hasExplicitScheme;
  const candidate = assumedScheme ? `https://${trimmed}` : trimmed;

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return {
      valid: false,
      reasonCode: "MALFORMED_URL",
      error: "This does not look like a valid website address (for example: https://example.com)."
    };
  }

  if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) {
    return {
      valid: false,
      reasonCode: "UNSUPPORTED_SCHEME",
      error: `Links using "${parsed.protocol}" are not supported. Only HTTP and HTTPS web addresses can be checked.`
    };
  }

  // Normalize hostname: lowercase and strip a single trailing FQDN dot if present.
  const normalizedHostname = parsed.hostname.toLowerCase().replace(/\.$/, "");

  if (!normalizedHostname) {
    return {
      valid: false,
      reasonCode: "MISSING_HOSTNAME",
      error: "The web address is missing a website domain name."
    };
  }

  // Reject hostnames with empty labels (e.g., "example..com") or leading/trailing hyphens on labels.
  const isIPv4 = isIPv4Hostname(normalizedHostname);
  const isIPv6 = isIPv6Hostname(normalizedHostname);

  if (!isIPv4 && !isIPv6) {
    const labels = normalizedHostname.split(".");
    const hasInvalidLabel = labels.some((label) => {
      if (!label || label.length > 63) {
        return true;
      }
      if (label.startsWith("-") || label.endsWith("-")) {
        return true;
      }
      return false;
    });

    if (hasInvalidLabel) {
      return {
        valid: false,
        reasonCode: "MALFORMED_URL",
        error: "The domain name format is invalid."
      };
    }
  }

  const rawHost = extractRawHost(candidate);
  const hasNonAsciiHostname = containsNonAscii(rawHost);
  const isPunycode = normalizedHostname
    .split(".")
    .some((label) => label.startsWith("xn--"));
  const isObfuscatedIp =
    isIPv4 && Boolean(rawHost) && !CANONICAL_IPV4_PATTERN.test(rawHost);

  return {
    valid: true,
    originalInput: trimmed,
    normalizedUrl: parsed.href,
    protocol: parsed.protocol,
    hostname: normalizedHostname,
    rawHost,
    port: parsed.port,
    pathname: parsed.pathname,
    search: parsed.search,
    hash: parsed.hash,
    username: parsed.username,
    password: parsed.password,
    assumedScheme,
    isIPv4,
    isIPv6,
    isObfuscatedIp,
    isPunycode,
    hasNonAsciiHostname
  };
}
