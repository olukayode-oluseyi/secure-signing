export const SECURE_SIGNER_ERROR_CODES = [
  'NOT_AVAILABLE',
  'BIOMETRICS_UNAVAILABLE',
  'BIOMETRICS_NOT_ENROLLED',
  'PASSCODE_NOT_SET',
  'AUTHENTICATION_CANCELLED',
  'AUTHENTICATION_FAILED',
  'AUTHENTICATION_LOCKED_OUT',
  'AUTHENTICATION_IN_PROGRESS',
  'KEY_NOT_FOUND',
  'KEY_ALREADY_EXISTS',
  'KEY_INVALIDATED',
  'SECURE_HARDWARE_UNAVAILABLE',
  'STRONGBOX_UNAVAILABLE',
  'DEVICE_LOCKED',
  'ACTIVITY_UNAVAILABLE',
  'INVALID_ARGUMENT',
  'PAYLOAD_TOO_LARGE',
  'SIGNING_FAILED',
  'UNKNOWN',
] as const;

export type SecureSignerErrorCode = (typeof SECURE_SIGNER_ERROR_CODES)[number];

const CODE_SET: ReadonlySet<string> = new Set(SECURE_SIGNER_ERROR_CODES);

export class SecureSignerError extends Error {
  readonly code: SecureSignerErrorCode;
  /** Platform-specific detail (e.g. "LAError.userCancel", "BiometricPrompt.ERROR_LOCKOUT_PERMANENT"). Informational only. */
  readonly platformCode?: string;

  constructor(code: SecureSignerErrorCode, message: string, platformCode?: string) {
    super(message);
    this.name = 'SecureSignerError';
    this.code = code;
    if (platformCode !== undefined) this.platformCode = platformCode;
    Object.setPrototypeOf(this, SecureSignerError.prototype);
  }
}

export function isSecureSignerError(e: unknown): e is SecureSignerError {
  return e instanceof SecureSignerError;
}

/**
 * Normalize anything thrown by the native layer into a SecureSignerError.
 * Native modules reject with `code` = one of SECURE_SIGNER_ERROR_CODES and a
 * message of the form "<text> [platform:<detail>]". Unknown codes become UNKNOWN
 * so the machine-readable contract never leaks raw platform codes.
 */
export function toSecureSignerError(e: unknown): SecureSignerError {
  if (e instanceof SecureSignerError) return e;
  const raw = (e ?? {}) as { code?: unknown; message?: unknown };
  const rawCode = typeof raw.code === 'string' ? raw.code.replace(/^ERR_/, '') : '';
  let message = typeof raw.message === 'string' ? raw.message : 'Unknown native error';
  let platformCode: string | undefined;
  const m = /\s*\[platform:([^\]]+)\]\s*$/.exec(message);
  if (m) {
    platformCode = m[1];
    message = message.slice(0, m.index);
  }
  if (CODE_SET.has(rawCode)) {
    return new SecureSignerError(rawCode as SecureSignerErrorCode, message, platformCode);
  }
  return new SecureSignerError('UNKNOWN', message, platformCode ?? (rawCode || undefined));
}
