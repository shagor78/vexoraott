import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Workspace root (/app/applet) regardless of whether invoked from root or backend/
export const WORKSPACE_ROOT = path.resolve(__dirname, '..', '..', '..');
export const BACKEND_ROOT = path.resolve(WORKSPACE_ROOT, 'backend');
export const FRONTEND_ROOT = path.resolve(WORKSPACE_ROOT, 'frontend');
export const UPLOADS_DIR = path.resolve(BACKEND_ROOT, 'uploads');
export const FRONTEND_ASSETS_IMAGES_DIR = path.resolve(FRONTEND_ROOT, 'src', 'assets', 'images');
export const FRONTEND_PUBLIC_DIR = path.resolve(FRONTEND_ROOT, 'public');
export const DEFAULT_EXCEL_PATH = path.resolve(WORKSPACE_ROOT, 'dataexcel.xlsx');

const rawEnvPort = Number(process.env.PORT);
const nginxProxyPort = Number(process.env.NGINX_PORT);
const defaultAppPort = Number(process.env.DEFAULT_APP_PORT) || 3000;

export const SERVER_PORT =
  Number.isFinite(rawEnvPort) && rawEnvPort > 0 && rawEnvPort !== nginxProxyPort
    ? rawEnvPort
    : defaultAppPort;
export const FRONTEND_DEV_PORT = Number(process.env.FRONTEND_PORT) || 5173;
export const IS_STANDALONE_API = process.env.API_ONLY === 'true';

export const ALLOWED_CORS_ORIGINS = (
  process.env.CORS_ORIGIN ||
  [
    `http://localhost:${FRONTEND_DEV_PORT}`,
    `http://127.0.0.1:${FRONTEND_DEV_PORT}`,
    `http://localhost:${SERVER_PORT}`,
    `http://127.0.0.1:${SERVER_PORT}`,
    process.env.APP_URL || '',
  ]
    .filter(Boolean)
    .join(',')
)
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

export const SESSION_COOKIE_NAME = 'velostream_session';

function resolveJwtSecret(): string {
  const configured = process.env.SESSION_SECRET?.trim();
  if (configured) {
    if (process.env.NODE_ENV === 'production' && configured.length < 32) {
      throw new Error('SESSION_SECRET must be at least 32 characters in production.');
    }
    return configured;
  }
  if (process.env.NODE_ENV === 'production') {
    throw new Error('SESSION_SECRET environment variable is required in production.');
  }
  const g = globalThis as typeof globalThis & { _vexoraRuntimeSessionSecret?: string };
  if (!g._vexoraRuntimeSessionSecret) {
    g._vexoraRuntimeSessionSecret = crypto.randomBytes(32).toString('hex');
  }
  return g._vexoraRuntimeSessionSecret;
}

export const JWT_SECRET = resolveJwtSecret();
