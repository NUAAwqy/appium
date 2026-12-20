import {errors, getResponseForW3CError} from '@appium/base-driver';
import type {NextFunction, Request, Response} from 'express';

import {log} from '../logger.js';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
/** Cap what a client can inject into the warning line through the Origin header. */
const MAX_LOGGED_ORIGIN_LENGTH = 255;

/**
 * Rejects state-changing requests that carry an `Origin` header (sent by browsers cross-origin),
 * including CORS "simple" form posts that skip preflight. Only used when CORS is not allowed.
 */
export function rejectBrowserOrigin(req: Request, res: Response, next: NextFunction): void {
  const origin = fetchHeaderValue(req, 'origin');
  if (!SAFE_METHODS.has(req.method) && origin !== undefined) {
    log.warn(`Rejecting ${req.method} ${req.path} from the browser origin ${escapeHeaderValue(origin)}`);
    // W3C defines no 403 error code, so only the body shape is W3C-compliant
    const [, body] = getResponseForW3CError(new errors.UnknownError('Browser-origin requests are not allowed'));
    res.status(403).json(body);
    return;
  }
  next();
}

function fetchHeaderValue(req: Request, name: string): string | undefined {
  const value = req.headers[name];
  return Array.isArray(value) ? value[0] : (value as string | undefined);
}

/**
 * Formats an untrusted header value for a single log line: JSON quoting escapes C0
 * controls and quotes, and C1 controls (U+0080-U+009F, which JSON.stringify leaves
 * raw) are escaped explicitly.
 */
function escapeHeaderValue(value: string): string {
  return JSON.stringify(value.slice(0, MAX_LOGGED_ORIGIN_LENGTH)).replace(
    /[\u0080-\u009f]/g,
    (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`,
  );
}
