/** Upload validation by size, extension and actual content (magic bytes). */
export const ALLOWED_UPLOADS: Record<string, { extensions: string[]; label: string }> = {
  'image/png': { extensions: ['png'], label: 'PNG image' },
  'image/jpeg': { extensions: ['jpg', 'jpeg'], label: 'JPEG image' },
  'image/webp': { extensions: ['webp'], label: 'WebP image' },
  'image/gif': { extensions: ['gif'], label: 'GIF image' },
  'application/pdf': { extensions: ['pdf'], label: 'PDF document' },
  'text/plain': { extensions: ['txt', 'eml'], label: 'Text file' },
};

export function sniffMediaType(bytes: Uint8Array): string | null {
  const b = bytes;
  const starts = (...sig: number[]) => sig.every((v, i) => b[i] === v);
  if (starts(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)) return 'image/png';
  if (starts(0xff, 0xd8, 0xff)) return 'image/jpeg';
  if (starts(0x47, 0x49, 0x46, 0x38)) return 'image/gif';
  if (starts(0x52, 0x49, 0x46, 0x46) && b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50) return 'image/webp';
  if (starts(0x25, 0x50, 0x44, 0x46, 0x2d)) return 'application/pdf';
  if (starts(0x4d, 0x5a) || starts(0x7f, 0x45, 0x4c, 0x46) || starts(0x50, 0x4b, 0x03, 0x04) || starts(0xca, 0xfe, 0xba, 0xbe)) return 'application/x-blocked';
  // Plain text: valid UTF-8 with no NUL bytes and no HTML/script markup.
  const sample = b.subarray(0, Math.min(b.length, 4096));
  if (sample.includes(0)) return null;
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(sample);
    if (/<\s*(script|html|svg|iframe|object|embed)\b/i.test(text)) return 'text/html';
    return 'text/plain';
  } catch {
    return null;
  }
}

export interface UploadCheck {
  ok: boolean;
  mediaType?: string;
  reason?: string;
}

export function validateUpload(fileName: string, bytes: Uint8Array, maxBytes: number): UploadCheck {
  if (bytes.length === 0) return { ok: false, reason: 'The file is empty.' };
  if (bytes.length > maxBytes) return { ok: false, reason: `Files must be ${Math.round(maxBytes / 1024 / 1024)} MB or smaller.` };
  const name = fileName.toLowerCase();
  if (name.length > 180 || /[\\/\0]/.test(name)) return { ok: false, reason: 'Invalid file name.' };
  const ext = name.includes('.') ? name.split('.').pop()! : '';
  const sniffed = sniffMediaType(bytes);
  if (!sniffed || !ALLOWED_UPLOADS[sniffed]) {
    return { ok: false, reason: 'This file type is not allowed. Upload a screenshot (PNG, JPEG, WebP, GIF), PDF or text file.' };
  }
  if (!ALLOWED_UPLOADS[sniffed]!.extensions.includes(ext)) {
    return { ok: false, reason: `The file's contents (${ALLOWED_UPLOADS[sniffed]!.label}) do not match its .${ext || '?'} extension.` };
  }
  return { ok: true, mediaType: sniffed };
}

export function safeFileName(name: string): string {
  const cleaned = name.normalize('NFKC').replace(/[^\w.\- ]+/g, '_').replace(/\s+/g, ' ').trim();
  return cleaned.slice(-120) || 'evidence';
}

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes as unknown as ArrayBuffer);
  return [...new Uint8Array(digest)].map((x) => x.toString(16).padStart(2, '0')).join('');
}
