// eslint-disable-next-line no-control-regex
const CONTROL_AND_CRLF_PATTERN = /[\r\n\x00-\x1F\x7F]/;
// eslint-disable-next-line no-control-regex
const CONTROL_AND_CRLF_GLOBAL = /[\r\n\x00-\x1F\x7F]/g;
const HTML_ANGLE_BRACKETS = /[<>]/;

export class InputSecurityError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly fieldErrors: Record<string, string> = {}
  ) {
    super(message);
  }
}

export function assertSafeText(
  raw: unknown,
  fieldName: string,
  options: { required?: boolean; minLength?: number; maxLength?: number } = {}
): string {
  const { required = true, minLength = 0, maxLength = 256 } = options;

  if (raw === undefined || raw === null) {
    if (required) {
      throw new InputSecurityError('VALIDATION_FAILED', 'Request payload failed validation.', {
        [fieldName]: `${fieldName} is required.`,
      });
    }
    return '';
  }

  if (typeof raw !== 'string') {
    throw new InputSecurityError('VALIDATION_FAILED', 'Request payload failed validation.', {
      [fieldName]: `${fieldName} must be a string.`,
    });
  }

  if (CONTROL_AND_CRLF_PATTERN.test(raw)) {
    throw new InputSecurityError('VALIDATION_FAILED', 'Request payload failed validation.', {
      [fieldName]: `Field '${fieldName}' contains prohibited control or CRLF characters.`,
    });
  }

  if (HTML_ANGLE_BRACKETS.test(raw)) {
    throw new InputSecurityError('VALIDATION_FAILED', 'Request payload failed validation.', {
      [fieldName]: `Field '${fieldName}' contains prohibited HTML angle brackets (< or >).`,
    });
  }

  const trimmed = raw.trim();
  if (required && trimmed.length === 0) {
    throw new InputSecurityError('VALIDATION_FAILED', 'Request payload failed validation.', {
      [fieldName]: `${fieldName} must not be blank.`,
    });
  }

  if (trimmed.length < minLength || trimmed.length > maxLength) {
    throw new InputSecurityError('VALIDATION_FAILED', 'Request payload failed validation.', {
      [fieldName]: `${fieldName} length must be between ${minLength} and ${maxLength} characters.`,
    });
  }

  return trimmed;
}

export function stripControlAndRejectHtml(raw: string, fieldName: string): string {
  const stripped = raw.replace(CONTROL_AND_CRLF_GLOBAL, ' ').trim();
  if (HTML_ANGLE_BRACKETS.test(stripped)) {
    throw new InputSecurityError('INPUT_HTML_REJECTED', `Field '${fieldName}' contains prohibited HTML angle brackets.`, {
      [fieldName]: 'HTML angle brackets are not permitted.',
    });
  }
  return stripped;
}

export function assertValidEmail(raw: unknown, fieldName = 'email'): string {
  const clean = assertSafeText(raw, fieldName, { required: true, minLength: 5, maxLength: 120 }).toLowerCase();
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(clean)) {
    throw new InputSecurityError('VALIDATION_FAILED', 'Request payload failed validation.', {
      [fieldName]: 'Must be a valid email address.',
    });
  }
  return clean;
}
