import crypto from 'node:crypto';
import { and, desc, eq, ne, sql } from 'drizzle-orm';
import { db } from '../../../database/index.ts';
import { packages, subscriptions, userDevices, users } from '../../../database/schema/index.ts';
import { isAdminRole } from '../middleware/auth.ts';

const hasPostgres = Boolean(process.env.SQL_HOST || process.env.DATABASE_URL);

export const RESERVED_USERNAMES = new Set([
  'admin',
  'administrator',
  'superadmin',
  'super_admin',
  'root',
  'system',
  'support',
  'help',
  'vexora',
  'velostream',
  'api',
  'auth',
  'login',
  'register',
  'signup',
  'signin',
  'logout',
  'profile',
  'account',
  'dashboard',
  'devices',
  'plans',
  'admin-login',
  'staff',
  'moderator',
  'operator',
  'editor',
  'null',
  'undefined',
  'anonymous',
  'guest',
  'me',
  'user',
  'users',
]);

export function normalizeUsername(raw: string): string {
  return raw.trim().toLowerCase();
}

export interface UsernameValidationResult {
  valid: boolean;
  normalized: string;
  error?: string;
}

export function validateUsername(raw: string): UsernameValidationResult {
  const trimmed = String(raw || '').trim();
  const normalized = trimmed.toLowerCase();

  if (!trimmed) {
    return { valid: false, normalized, error: 'Username is required' };
  }
  if (/\s/.test(trimmed)) {
    return { valid: false, normalized, error: 'Username cannot contain spaces' };
  }
  if (trimmed.includes('@')) {
    return { valid: false, normalized, error: 'Username cannot contain @' };
  }
  if (normalized.length < 3 || normalized.length > 32) {
    return { valid: false, normalized, error: 'Username must be between 3 and 32 characters' };
  }
  if (!/^[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]$/.test(normalized)) {
    return {
      valid: false,
      normalized,
      error:
        'Username may only contain letters, numbers, dots, underscores, and hyphens, and must start and end with a letter or number',
    };
  }
  if (/[._-]{2}/.test(normalized)) {
    return {
      valid: false,
      normalized,
      error: 'Username cannot contain consecutive dots, underscores, or hyphens',
    };
  }
  if (!/[a-z]/.test(normalized)) {
    return { valid: false, normalized, error: 'Username must include at least one letter' };
  }
  if (RESERVED_USERNAMES.has(normalized)) {
    return { valid: false, normalized, error: 'This username is reserved and cannot be used' };
  }
  return { valid: true, normalized };
}

export type LoginIdentifierClassification =
  | { kind: 'email'; value: string }
  | { kind: 'phone'; value: string; compact: string }
  | { kind: 'username'; value: string };

export function classifyLoginIdentifier(raw: string): LoginIdentifierClassification {
  const trimmed = String(raw || '').trim();
  if (trimmed.includes('@')) {
    return { kind: 'email', value: trimmed.toLowerCase() };
  }
  if (/^\+?[0-9][0-9\s().-]{4,22}[0-9]$/.test(trimmed)) {
    return {
      kind: 'phone',
      value: trimmed,
      compact: trimmed.replace(/[\s().-]/g, ''),
    };
  }
  return { kind: 'username', value: trimmed.toLowerCase() };
}

export async function isUsernameAvailable(
  normalizedUsername: string,
  excludeUserId?: number
): Promise<boolean> {
  const conditions = [sql`lower(${users.username}) = ${normalizedUsername}`];
  if (excludeUserId !== undefined) {
    conditions.push(ne(users.id, excludeUserId));
  }
  const [existing] = await db
    .select({ id: users.id })
    .from(users)
    .where(and(...conditions))
    .limit(1);
  return !existing;
}

export class DeviceLimitError extends Error {
  statusCode = 403;
  code = 'DEVICE_LIMIT_REACHED';
  activeDevices: number;
  maxDevices: number;
  planName: string | null;

  constructor(params: {
    activeDevices: number;
    maxDevices: number;
    planName: string | null;
  }) {
    const planLabel = params.planName ? `${params.planName} plan` : 'current account tier';
    super(
      `Device limit reached (${params.activeDevices}/${params.maxDevices} active devices allowed on your ${planLabel}). Sign out or remove an authorized device from Account -> Devices before signing in on a new device.`
    );
    this.activeDevices = params.activeDevices;
    this.maxDevices = params.maxDevices;
    this.planName = params.planName;
  }
}

// Per-user async queue guarantees atomic serialization under both single-process
// in-memory fallback and concurrent PG requests alongside SELECT ... FOR UPDATE.
const userDeviceLocks = new Map<number, Promise<void>>();

export async function withUserDeviceLock<T>(userId: number, fn: () => Promise<T>): Promise<T> {
  const prev = userDeviceLocks.get(userId) || Promise.resolve();
  let release!: () => void;
  const current = new Promise<void>((resolve) => {
    release = resolve;
  });
  const chained = prev.then(() => current, () => current);
  userDeviceLocks.set(userId, chained);

  await prev.catch(() => undefined);
  try {
    return await fn();
  } finally {
    release();
    if (userDeviceLocks.get(userId) === chained) {
      userDeviceLocks.delete(userId);
    }
  }
}

export function sanitizeDeviceInput(params: {
  deviceIdentifier?: string;
  deviceName?: string;
  platform?: string;
  userAgent?: string;
  ipAddress?: string;
}) {
  const cleanUa = String(params.userAgent || '')
    .replace(/[\u0000-\u001F\u007F]/g, '')
    .trim()
    .slice(0, 500);
  const cleanPlatform =
    String(params.platform || '')
      .replace(/[\u0000-\u001F\u007F]/g, '')
      .trim()
      .slice(0, 40) || 'Web';
  const cleanName =
    String(params.deviceName || '')
      .replace(/[\u0000-\u001F\u007F]/g, '')
      .trim()
      .slice(0, 120) || 'Web Browser';
  const rawFp = String(params.deviceIdentifier || '')
    .replace(/[\u0000-\u001F\u007F]/g, '')
    .trim()
    .slice(0, 128);

  const deviceIdentifier =
    rawFp ||
    crypto
      .createHash('sha256')
      .update(`${cleanUa || 'browser'}_${cleanPlatform}`)
      .digest('hex')
      .slice(0, 24);

  return {
    deviceIdentifier,
    deviceName: cleanName,
    platform: cleanPlatform,
    userAgent: cleanUa,
    ipAddress: String(params.ipAddress || '').slice(0, 80),
  };
}

export async function resolveEffectiveDevicePolicy(
  tx: any,
  userId: number,
  userRole: string
): Promise<{ maxDevices: number | null; planName: string | null }> {
  if (isAdminRole(userRole)) {
    return { maxDevices: null, planName: 'Administrator' };
  }

  const now = new Date();
  const activeRows = await tx
    .select({
      subscription: subscriptions,
      package: packages,
    })
    .from(subscriptions)
    .innerJoin(packages, eq(subscriptions.packageId, packages.id))
    .where(and(eq(subscriptions.userId, userId), eq(subscriptions.status, 'active')))
    .orderBy(desc(subscriptions.expiresAt));

  let validSub: { subscription: any; package: any } | null = null;
  for (const row of activeRows) {
    if (new Date(row.subscription.expiresAt) > now) {
      if (!validSub) validSub = row;
    } else {
      await tx
        .update(subscriptions)
        .set({ status: 'expired' })
        .where(eq(subscriptions.id, row.subscription.id));
    }
  }

  if (validSub) {
    return {
      maxDevices: Math.max(1, Number(validSub.package?.maxDevices || 1)),
      planName: validSub.package?.name || null,
    };
  }

  // Policy for viewers without an active subscription (e.g., expired or declined trial):
  // cap at 1 active device so users can access /plans and /devices without multi-device sharing.
  return { maxDevices: 1, planName: null };
}

export async function authorizeAndUpsertDevice(params: {
  userId: number;
  userRole: string;
  deviceIdentifier?: string;
  deviceName?: string;
  platform?: string;
  userAgent?: string;
  ipAddress?: string;
}) {
  const normalized = sanitizeDeviceInput(params);

  return withUserDeviceLock(params.userId, async () => {
    return db.transaction(async (tx) => {
      if (hasPostgres && typeof (tx as any).execute === 'function') {
        await (tx as any).execute(sql`SELECT id FROM users WHERE id = ${params.userId} FOR UPDATE`);
      }

      const policy = await resolveEffectiveDevicePolicy(tx, params.userId, params.userRole);

      const [existing] = await tx
        .select()
        .from(userDevices)
        .where(
          and(
            eq(userDevices.userId, params.userId),
            eq(userDevices.deviceIdentifier, normalized.deviceIdentifier)
          )
        );

      if (existing && !existing.isRevoked) {
        const [updated] = await tx
          .update(userDevices)
          .set({
            deviceName: normalized.deviceName,
            platform: normalized.platform,
            userAgent: normalized.userAgent,
            ipAddress: normalized.ipAddress,
            lastActiveAt: new Date(),
          })
          .where(eq(userDevices.id, existing.id))
          .returning();

        const activeRows = await tx
          .select({ id: userDevices.id })
          .from(userDevices)
          .where(and(eq(userDevices.userId, params.userId), eq(userDevices.isRevoked, false)));

        return {
          device: updated,
          activeDevices: activeRows.length,
          maxDevices: policy.maxDevices,
          planName: policy.planName,
        };
      }

      const activeRows = await tx
        .select({ id: userDevices.id })
        .from(userDevices)
        .where(and(eq(userDevices.userId, params.userId), eq(userDevices.isRevoked, false)));

      if (policy.maxDevices !== null && activeRows.length >= policy.maxDevices) {
        throw new DeviceLimitError({
          activeDevices: activeRows.length,
          maxDevices: policy.maxDevices,
          planName: policy.planName,
        });
      }

      if (existing && existing.isRevoked) {
        const [restored] = await tx
          .update(userDevices)
          .set({
            isRevoked: false,
            deviceName: normalized.deviceName,
            platform: normalized.platform,
            userAgent: normalized.userAgent,
            ipAddress: normalized.ipAddress,
            lastActiveAt: new Date(),
          })
          .where(eq(userDevices.id, existing.id))
          .returning();

        return {
          device: restored,
          activeDevices: activeRows.length + 1,
          maxDevices: policy.maxDevices,
          planName: policy.planName,
        };
      }

      const [created] = await tx
        .insert(userDevices)
        .values({
          userId: params.userId,
          deviceIdentifier: normalized.deviceIdentifier,
          deviceName: normalized.deviceName,
          platform: normalized.platform,
          userAgent: normalized.userAgent,
          ipAddress: normalized.ipAddress,
          lastActiveAt: new Date(),
          isRevoked: false,
        })
        .onConflictDoUpdate({
          target: [userDevices.userId, userDevices.deviceIdentifier],
          set: {
            isRevoked: false,
            deviceName: normalized.deviceName,
            platform: normalized.platform,
            userAgent: normalized.userAgent,
            ipAddress: normalized.ipAddress,
            lastActiveAt: new Date(),
          },
        })
        .returning();

      return {
        device: created,
        activeDevices: activeRows.length + 1,
        maxDevices: policy.maxDevices,
        planName: policy.planName,
      };
    });
  });
}
