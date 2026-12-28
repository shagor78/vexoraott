import type { NextFunction, Request, Response } from 'express';
import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import { and, eq, gt, isNull, ne } from 'drizzle-orm';
import { db } from '../../../database/index.ts';
import { adminRoles, auditLogs, userDevices, users, userSessions } from '../../../database/schema/index.ts';
import { JWT_SECRET, SESSION_COOKIE_NAME } from '../config/env.ts';

export { SESSION_COOKIE_NAME };

export const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export const ADMIN_ROLE_NAMES = new Set(['admin', 'super_admin', 'editor', 'operator']);

export function isAdminRole(role: string | null | undefined): boolean {
  return Boolean(role && ADMIN_ROLE_NAMES.has(role));
}

function getEncryptionKey(): Buffer {
  return crypto.createHash('sha256').update(String(JWT_SECRET)).digest();
}

export function encryptSecret(plainText: string): string {
  if (!plainText) return '';
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', getEncryptionKey(), iv);
  const encrypted = Buffer.concat([cipher.update(plainText, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

export function decryptSecret(cipherText: string | null | undefined): string {
  if (!cipherText || !cipherText.includes(':')) return '';
  try {
    const [ivHex, tagHex, dataHex] = cipherText.split(':');
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      getEncryptionKey(),
      Buffer.from(ivHex, 'hex')
    );
    decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(dataHex, 'hex')),
      decipher.final(),
    ]);
    return decrypted.toString('utf8');
  } catch {
    return '';
  }
}

export function maskSecretPreview(secret: string): string {
  const s = secret.trim();
  if (!s) return '';
  if (s.length <= 8) return `${s.slice(0, 2)}****`;
  return `${s.slice(0, 4)}****${s.slice(-4)}`;
}

export interface AuthenticatedUser {
  id: number;
  uid: string;
  username: string | null;
  email: string | null;
  phone: string | null;
  fullName: string;
  avatarUrl: string | null;
  role: string;
  roleId: number | null;
  permissions: string[];
  allowedWebsiteIds: number[] | null;
  emailVerified: boolean;
  trialUsed: boolean;
  status: string;
}

export interface AuthRequest extends Request {
  currentUser?: AuthenticatedUser;
  sessionId?: string;
}

export interface SessionTokenPayload {
  userId: number;
  uid: string;
  role: string;
  sid?: string;
}

export async function createUserSession(params: {
  userId: number;
  deviceId?: number | null;
  userAgent?: string;
  ipAddress?: string;
  ttlMs?: number;
}): Promise<{ sessionId: string; expiresAt: Date }> {
  const sessionId = crypto.randomBytes(24).toString('hex');
  const now = new Date();
  const expiresAt = new Date(now.getTime() + (params.ttlMs ?? SESSION_TTL_MS));
  await db.insert(userSessions).values({
    sessionId,
    userId: params.userId,
    deviceId: params.deviceId ?? null,
    userAgent: (params.userAgent || '').slice(0, 512),
    ipAddress: (params.ipAddress || '').slice(0, 128),
    expiresAt,
    revokedAt: null,
    lastActiveAt: now,
  });
  return { sessionId, expiresAt };
}

export async function revokeSessionById(sessionId: string): Promise<void> {
  if (!sessionId) return;
  await db
    .update(userSessions)
    .set({ revokedAt: new Date() })
    .where(and(eq(userSessions.sessionId, sessionId), isNull(userSessions.revokedAt)));
}

export async function revokeDeviceSessions(userId: number, deviceId: number): Promise<void> {
  await db
    .update(userSessions)
    .set({ revokedAt: new Date() })
    .where(
      and(
        eq(userSessions.userId, userId),
        eq(userSessions.deviceId, deviceId),
        isNull(userSessions.revokedAt)
      )
    );
}

export async function revokeAllUserSessions(
  userId: number,
  exceptSessionId?: string
): Promise<void> {
  const condition = exceptSessionId
    ? and(
        eq(userSessions.userId, userId),
        isNull(userSessions.revokedAt),
        ne(userSessions.sessionId, exceptSessionId)
      )
    : and(eq(userSessions.userId, userId), isNull(userSessions.revokedAt));
  await db.update(userSessions).set({ revokedAt: new Date() }).where(condition);
}

export function signSessionToken(user: {
  id: number;
  uid: string;
  role: string;
  sid?: string;
}): string {
  const payload: SessionTokenPayload = {
    userId: user.id,
    uid: user.uid,
    role: user.role,
    ...(user.sid ? { sid: user.sid } : {}),
  };
  return jwt.sign(payload, JWT_SECRET, {
    expiresIn: '7d',
  });
}

export function verifySessionToken(token: string): SessionTokenPayload | null {
  try {
    return jwt.verify(token, JWT_SECRET) as SessionTokenPayload;
  } catch {
    return null;
  }
}

async function loadUserWithPermissions(
  whereCol: 'id' | 'uid',
  value: number | string
): Promise<AuthenticatedUser | null> {
  const [userRow] = await db
    .select()
    .from(users)
    .where(whereCol === 'id' ? eq(users.id, Number(value)) : eq(users.uid, String(value)));

  if (!userRow) return null;

  let permissions: string[] = [];
  let roleAllowedWebsites: number[] | null = null;
  if (userRow.roleId) {
    const [roleRow] = await db.select().from(adminRoles).where(eq(adminRoles.id, userRow.roleId));
    if (roleRow) {
      permissions = roleRow.permissions;
      roleAllowedWebsites = Array.isArray(roleRow.allowedWebsiteIds)
        ? roleRow.allowedWebsiteIds
        : null;
    }
  } else if (userRow.role === 'super_admin' || userRow.role === 'admin') {
    permissions = ['*'];
  }

  const userAllowedWebsites = Array.isArray(userRow.allowedWebsiteIds)
    ? userRow.allowedWebsiteIds
    : roleAllowedWebsites;

  return {
    id: userRow.id,
    uid: userRow.uid,
    username: userRow.username ?? null,
    email: userRow.email,
    phone: userRow.phone,
    fullName: userRow.fullName,
    avatarUrl: userRow.avatarUrl,
    role: userRow.role,
    roleId: userRow.roleId,
    permissions,
    allowedWebsiteIds: userRow.role === 'super_admin' ? null : userAllowedWebsites,
    emailVerified: userRow.emailVerified,
    trialUsed: userRow.trialUsed,
    status: userRow.status,
  };
}

export function canAccessWebsite(
  user: AuthenticatedUser | undefined,
  websiteId: number | null | undefined
): boolean {
  if (!user) return false;
  if (user.role === 'super_admin' || !user.allowedWebsiteIds) return true;
  if (!websiteId) return true;
  return user.allowedWebsiteIds.includes(Number(websiteId));
}

export async function optionalAuth(req: AuthRequest, _res: Response, next: NextFunction) {
  try {
    const cookieToken = req.cookies?.[SESSION_COOKIE_NAME];
    const authHeader = req.headers.authorization;
    const bearerToken = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
    const token = bearerToken || cookieToken;

    if (!token) return next();

    const localDecoded = verifySessionToken(token);
    if (!localDecoded || !localDecoded.sid) {
      return next();
    }

    const now = new Date();
    const [sessionRow] = await db
      .select()
      .from(userSessions)
      .where(
        and(
          eq(userSessions.sessionId, localDecoded.sid),
          eq(userSessions.userId, localDecoded.userId),
          isNull(userSessions.revokedAt),
          gt(userSessions.expiresAt, now)
        )
      )
      .limit(1);

    if (!sessionRow) {
      return next();
    }

    if (sessionRow.deviceId) {
      const [deviceRow] = await db
        .select({ isRevoked: userDevices.isRevoked })
        .from(userDevices)
        .where(eq(userDevices.id, sessionRow.deviceId))
        .limit(1);
      if (deviceRow && deviceRow.isRevoked) {
        return next();
      }
    }

    const loaded = await loadUserWithPermissions('id', localDecoded.userId);
    if (loaded && loaded.status === 'active') {
      req.currentUser = loaded;
      req.sessionId = sessionRow.sessionId;
    }
    return next();
  } catch (err) {
    console.error('optionalAuth error:', err);
    return next();
  }
}

export async function requireAuth(req: AuthRequest, res: Response, next: NextFunction) {
  await optionalAuth(req, res, () => {
    if (!req.currentUser) {
      return res.status(401).json({ error: 'Authentication required' });
    }
    if (req.currentUser.status !== 'active') {
      return res.status(403).json({ error: 'Account is suspended' });
    }
    next();
  });
}

export function requireAdmin(permission?: string) {
  return async (req: AuthRequest, res: Response, next: NextFunction) => {
    await requireAuth(req, res, () => {
      const user = req.currentUser;
      if (!user) return;
      if (!isAdminRole(user.role)) {
        return res.status(403).json({ error: 'Administrator privileges required' });
      }
      if (
        permission &&
        !user.permissions.includes('*') &&
        !user.permissions.includes(permission)
      ) {
        return res.status(403).json({ error: `Missing permission: ${permission}` });
      }
      const targetSiteRaw = req.headers['x-target-website-id'];
      if (targetSiteRaw) {
        const siteId = Number(targetSiteRaw);
        if (Number.isFinite(siteId) && siteId > 0 && !canAccessWebsite(user, siteId)) {
          return res.status(403).json({ error: 'You do not have access to this OTT website' });
        }
      }
      next();
    });
  };
}

export async function recordAuditLog(params: {
  actor?: AuthenticatedUser | null;
  action: string;
  entityType: string;
  entityId?: string | number;
  details?: Record<string, unknown>;
  ipAddress?: string;
}) {
  try {
    await db.insert(auditLogs).values({
      actorUserId: params.actor?.id ?? null,
      actorEmail: params.actor?.email || params.actor?.username || params.actor?.phone || 'system',
      action: params.action,
      entityType: params.entityType,
      entityId: params.entityId !== undefined ? String(params.entityId) : '',
      details: params.details ?? {},
      ipAddress: params.ipAddress ?? '',
    });
  } catch (err) {
    console.error('Failed to record audit log:', err);
  }
}
