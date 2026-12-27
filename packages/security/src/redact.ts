/**
 * Redaction for logs, analytics and stored previews. Removes secrets and
 * personal identifiers. Deliberately aggressive: false positives are fine.
 */
const RULES: [RegExp, string][] = [
  [/\b(?:\d[ -]?){13,19}\b/g, '[card-number]'],
  [/\b\d{2}[- ]\d{2}[- ]\d{2}\b/g, '[sort-code]'],
  [/\b[A-Z]{2}\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b/gi, '[ni-number]'],
  [/\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}(?:\s?[A-Z0-9]{1,3})?\b/g, '[iban]'],
  [/(?:\+44\s?|\b0)\d(?:[\s-]?\d){8,10}\b/g, '[phone]'],
  [/\b(password|passcode|pin|otp|code|cvv|cvc|memorable word)\s*(?:is|:|=)?\s*["']?[^\s"',.;]{3,}/gi, '$1 [redacted]'],
  [/\b\d{4,8}\b(?=[^\n]{0,40}\b(code|otp|passcode|pin)\b)/gi, '[code]'],
  [/\b(?:code|otp|passcode|pin)\b[^\n\d]{0,20}\b\d{4,8}\b/gi, '[code]'],
  [/[a-z0-9._%+-]+@([a-z0-9-]+\.)+[a-z]{2,24}/gi, '[email]'],
  [/\b(?:bearer|token|api[_-]?key|secret)\s*[:=]?\s*[A-Za-z0-9._-]{12,}/gi, '[secret]'],
  [/\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{8,}\b/g, '[secret]'],
  [/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, '[jwt]'],
];

export function redact(input: string): string {
  let out = input;
  for (const [re, rep] of RULES) out = out.replace(re, rep);
  return out;
}

/** Short, redacted preview for storage when the user consents to keep a check. */
export function redactedPreview(input: string, max = 280): string {
  const r = redact(input.replace(/\s+/g, ' ').trim());
  return r.length > max ? `${r.slice(0, max)}…` : r;
}

const SENSITIVE_KEYS = /^(content|body|text|message|password|token|secret|authorization|cookie|otp|card|email|phone|input|note)$/i;

/** Deep-redacts an object for structured logging. Removes message bodies entirely. */
export function redactForLog(value: unknown, depth = 0): unknown {
  if (depth > 5) return '[depth]';
  if (typeof value === 'string') return redact(value).slice(0, 200);
  if (Array.isArray(value)) return value.slice(0, 20).map((v) => redactForLog(v, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = SENSITIVE_KEYS.test(k) ? '[omitted]' : redactForLog(v, depth + 1);
    }
    return out;
  }
  return value;
}
