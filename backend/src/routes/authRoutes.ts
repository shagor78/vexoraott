import { Router, type Request, type Response } from 'express';
import bcrypt from 'bcryptjs';
import crypto from 'node:crypto';
import { and, desc, eq, isNull, ne, or, sql } from 'drizzle-orm';
import { z } from 'zod';
import { adminChangeProfileSchema } from '../validators/schemas.ts';
import { db, flushDatabaseSync } from '../../../database/index.ts';
import {
  emailVerifications,
  notifications,
  packages,
  passwordResets,
  subscriptions,
  systemErrorLogs,
  userDevices,
  users,
} from '../../../database/schema/index.ts';
import {
  type AuthRequest,
  createUserSession,
  isAdminRole,
  recordAuditLog,
  requireAdmin,
  requireAuth,
  revokeAllUserSessions,
  revokeDeviceSessions,
  revokeSessionById,
  SESSION_COOKIE_NAME,
  SESSION_TTL_MS,
  signSessionToken,
  verifySessionToken,
} from '../middleware/auth.ts';
import {
  authorizeAndUpsertDevice,
  classifyLoginIdentifier,
  DeviceLimitError,
  isUsernameAvailable,
  resolveEffectiveDevicePolicy,
  validateUsername,
  withUserDeviceLock,
} from '../services/authDevicePolicy.ts';
import { activateUserSubscription, ensureUserWallet } from '../services/walletAndSub.ts';

const BCRYPT_ROUNDS = 12;

function validateStrongPassword(password: string, minLength = 8): string | null {
  if (!password || password.length < minLength) {
    return `Password must be at least ${minLength} characters long.`;
  }
  if (!/[a-z]/.test(password) || !/[A-Z]/.test(password) || !/[0-9]/.test(password)) {
    return 'Password must include uppercase, lowercase, and numeric characters.';
  }
  return null;
}

const attemptTracker = new Map<string, { count: number; resetAt: number }>();

function checkRateLimit(key: string, maxAttempts = 5, windowMs = 15 * 60 * 1000) {
  const now = Date.now();
  const entry = attemptTracker.get(key);
  if (!entry || now > entry.resetAt) {
    return { blocked: false, remaining: maxAttempts, retryAfterSeconds: 0 };
  }
  if (entry.count >= maxAttempts) {
    return {
      blocked: true,
      remaining: 0,
      retryAfterSeconds: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)),
    };
  }
  return { blocked: false, remaining: maxAttempts - entry.count, retryAfterSeconds: 0 };
}

function recordRateAttempt(key: string, windowMs = 15 * 60 * 1000) {
  const now = Date.now();
  const entry = attemptTracker.get(key);
  if (!entry || now > entry.resetAt) {
    attemptTracker.set(key, { count: 1, resetAt: now + windowMs });
  } else {
    entry.count += 1;
  }
}

function clearRateAttempts(key: string) {
  attemptTracker.delete(key);
}

const router = Router();

function shouldExposeDevToken(smtpConfigured: boolean): boolean {
  return !smtpConfigured && process.env.NODE_ENV !== 'production';
}

function getSessionCookieOptions(req: Request) {
  const forwardedProto = String(req.headers['x-forwarded-proto'] || '')
    .split(',')[0]
    .trim()
    .toLowerCase();
  const isHttps = req.secure || forwardedProto === 'https';
  return {
    httpOnly: true,
    sameSite: (isHttps ? 'none' : 'lax') as 'none' | 'lax',
    secure: isHttps,
    path: '/',
  };
}

function setSessionCookie(req: Request, res: Response, token: string) {
  const opts = getSessionCookieOptions(req);
  res.cookie(SESSION_COOKIE_NAME, token, {
    ...opts,
    maxAge: SESSION_TTL_MS,
  });
  if (opts.secure) {
    const existing = res.getHeader('Set-Cookie');
    const appendPartitioned = (header: string) =>
      header.startsWith(`${SESSION_COOKIE_NAME}=`) && !/;\s*Partitioned\b/i.test(header)
        ? `${header}; Partitioned`
        : header;
    if (Array.isArray(existing)) {
      res.setHeader('Set-Cookie', existing.map((h) => appendPartitioned(String(h))));
    } else if (typeof existing === 'string') {
      res.setHeader('Set-Cookie', appendPartitioned(existing));
    }
  }
}

const registerSchema = z.object({
  username: z.string().trim().max(32).optional().or(z.literal('')),
  email: z.string().email().optional().or(z.literal('')),
  phone: z.string().min(6).max(24).optional().or(z.literal('')),
  password: z.string().min(1, 'Password is required'),
  fullName: z.string().min(2, 'Full name is required').max(120),
  deviceFingerprint: z.string().optional(),
  deviceName: z.string().optional(),
  platform: z.string().optional(),
  activateFreeTrial: z.boolean().optional(),
});

router.get('/username-available', async (req, res) => {
  try {
    const raw = String(req.query.username || '');
    const validation = validateUsername(raw);
    if (!validation.valid) {
      return res.json({
        valid: false,
        available: false,
        normalized: validation.normalized,
        reason: validation.error,
      });
    }
    const available = await isUsernameAvailable(validation.normalized);
    res.json({
      valid: true,
      available,
      normalized: validation.normalized,
      reason: available ? undefined : 'That username is already taken',
    });
  } catch (err) {
    console.error('Username availability check failed:', err);
    res.status(500).json({ error: 'Unable to validate username' });
  }
});

router.post('/register', async (req, res) => {
  try {
    const regRateKey = `register:${req.ip || 'unknown'}`;
    const regRate = checkRateLimit(regRateKey, 50, 15 * 60 * 1000);
    if (regRate.blocked) {
      return res.status(429).json({
        error: `Too many registration attempts. Please try again in ${regRate.retryAfterSeconds}s.`,
        retryAfterSeconds: regRate.retryAfterSeconds,
      });
    }
    recordRateAttempt(regRateKey);

    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid registration data' });
    }

    const passwordError = validateStrongPassword(parsed.data.password, 8);
    if (passwordError) {
      return res.status(400).json({ error: passwordError });
    }

    const rawUsername = parsed.data.username?.trim() || '';
    const email = parsed.data.email?.trim().toLowerCase() || null;
    const phone = parsed.data.phone?.trim() || null;

    let username: string | null = null;
    if (rawUsername) {
      const validation = validateUsername(rawUsername);
      if (!validation.valid) {
        return res.status(400).json({ error: validation.error || 'Invalid username' });
      }
      username = validation.normalized;
      if (!(await isUsernameAvailable(username))) {
        return res.status(409).json({ error: 'That username is already taken' });
      }
    }

    if (!email && !phone && !username) {
      return res
        .status(400)
        .json({ error: 'Please provide a username, email address, or phone number' });
    }

    const checks = [];
    if (username) checks.push(sql`lower(${users.username}) = ${username}`);
    if (email) checks.push(eq(users.email, email));
    if (phone) checks.push(eq(users.phone, phone));

    const [existing] = await db.select().from(users).where(or(...checks));
    if (existing) {
      if (username && (existing.username || '').toLowerCase() === username) {
        return res.status(409).json({ error: 'That username is already taken' });
      }
      return res.status(409).json({ error: 'An account with this email or phone already exists' });
    }

    const passwordHash = await bcrypt.hash(parsed.data.password, BCRYPT_ROUNDS);
    const uid = `local_${crypto.randomUUID()}`;

    const [createdUser] = await db
      .insert(users)
      .values({
        uid,
        username,
        email,
        phone,
        passwordHash,
        fullName: parsed.data.fullName.trim(),
        role: 'user',
        emailVerified: false,
        trialUsed: false,
        trialDeviceFingerprint: parsed.data.deviceFingerprint || null,
        status: 'active',
      })
      .returning();

    await ensureUserWallet(createdUser.id);

    let trialWarning: string | null = null;
    let activatedTrial = false;
    if (parsed.data.activateFreeTrial !== false) {
      const [trialPkg] = await db.select().from(packages).where(eq(packages.isTrial, true));
      if (trialPkg) {
        try {
          await activateUserSubscription({
            userId: createdUser.id,
            packageId: trialPkg.id,
            paymentMethod: 'trial',
            deviceFingerprint: parsed.data.deviceFingerprint,
          });
          activatedTrial = true;
        } catch (trialErr: any) {
          trialWarning = trialErr?.message || 'Free trial was not activated due to device eligibility.';
        }
      }
    }

    const deviceResult = await authorizeAndUpsertDevice({
      userId: createdUser.id,
      userRole: createdUser.role,
      deviceIdentifier: parsed.data.deviceFingerprint,
      deviceName: parsed.data.deviceName || 'Web Browser',
      platform: parsed.data.platform || 'Web',
      userAgent: req.headers['user-agent'],
      ipAddress: req.ip,
    });

    let verificationToken: string | null = null;
    if (email) {
      verificationToken = crypto.randomBytes(24).toString('hex');
      await db.insert(emailVerifications).values({
        userId: createdUser.id,
        token: verificationToken,
        expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000),
      });
    }

    const session = await createUserSession({
      userId: createdUser.id,
      deviceId: deviceResult.device?.id ?? null,
      userAgent: String(req.headers['user-agent'] || ''),
      ipAddress: req.ip || '',
    });

    const token = signSessionToken({
      id: createdUser.id,
      uid: createdUser.uid,
      role: createdUser.role,
      sid: session.sessionId,
    });
    setSessionCookie(req, res, token);

    const smtpConfigured = Boolean(process.env.SMTP_HOST && process.env.SMTP_USER);

    res.status(201).json({
      user: {
        id: createdUser.id,
        uid: createdUser.uid,
        username: createdUser.username ?? null,
        email: createdUser.email,
        phone: createdUser.phone,
        fullName: createdUser.fullName,
        role: createdUser.role,
        emailVerified: createdUser.emailVerified,
        trialUsed: activatedTrial,
      },
      token,
      activatedTrial,
      trialWarning,
      emailVerification: email
        ? {
            sent: smtpConfigured,
            verificationToken: shouldExposeDevToken(smtpConfigured) ? verificationToken : undefined,
          }
        : null,
    });
  } catch (err: any) {
    if (err?.code === '23505') {
      return res.status(409).json({ error: 'Username, email, or phone is already registered' });
    }
    console.error('Register error:', err);
    res.status(500).json({ error: 'Registration failed' });
  }
});

const loginSchema = z.object({
  identifier: z.string().trim().min(2, 'Username, email, or phone is required'),
  password: z.string().min(1, 'Password is required'),
  deviceFingerprint: z.string().optional(),
  deviceName: z.string().optional(),
  platform: z.string().optional(),
});

router.post('/login', async (req, res) => {
  try {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid credentials' });
    }

    const classified = classifyLoginIdentifier(parsed.data.identifier);
    const loginRateKey = `login:${req.ip || 'unknown'}:${classified.value}`;
    const loginRate = checkRateLimit(loginRateKey, 10, 15 * 60 * 1000);
    if (loginRate.blocked) {
      return res.status(429).json({
        error: `Too many failed sign-in attempts. Please retry in ${loginRate.retryAfterSeconds}s.`,
        retryAfterSeconds: loginRate.retryAfterSeconds,
      });
    }

    let user: typeof users.$inferSelect | undefined;

    if (classified.kind === 'email') {
      [user] = await db.select().from(users).where(eq(users.email, classified.value));
    } else if (classified.kind === 'phone') {
      [user] = await db
        .select()
        .from(users)
        .where(or(eq(users.phone, classified.value), eq(users.phone, classified.compact)));
    } else {
      [user] = await db
        .select()
        .from(users)
        .where(sql`lower(${users.username}) = ${classified.value}`);
    }

    if (!user) {
      recordRateAttempt(loginRateKey);
      return res
        .status(401)
        .json({ error: 'Invalid credentials. Please check your username, email/phone, and password.' });
    }

    if (!user.passwordHash) {
      recordRateAttempt(loginRateKey);
      return res.status(401).json({
        error:
          'Password login is not yet configured for this account. Use "Forgot password?" with your account email to set a password.',
        code: 'PASSWORD_SETUP_REQUIRED',
      });
    }

    if (user.status !== 'active') {
      return res.status(403).json({ error: 'Account has been suspended by an administrator' });
    }

    const valid = await bcrypt.compare(parsed.data.password, user.passwordHash);
    if (!valid) {
      recordRateAttempt(loginRateKey);
      return res
        .status(401)
        .json({ error: 'Invalid credentials. Please check your username, email/phone, and password.' });
    }

    clearRateAttempts(loginRateKey);
    await ensureUserWallet(user.id);
    const deviceResult = await authorizeAndUpsertDevice({
      userId: user.id,
      userRole: user.role,
      deviceIdentifier: parsed.data.deviceFingerprint,
      deviceName: parsed.data.deviceName || 'Web Browser',
      platform: parsed.data.platform || 'Web',
      userAgent: req.headers['user-agent'],
      ipAddress: req.ip,
    });

    const session = await createUserSession({
      userId: user.id,
      deviceId: deviceResult.device?.id ?? null,
      userAgent: String(req.headers['user-agent'] || ''),
      ipAddress: req.ip || '',
    });

    const token = signSessionToken({
      id: user.id,
      uid: user.uid,
      role: user.role,
      sid: session.sessionId,
    });
    setSessionCookie(req, res, token);

    res.json({
      user: {
        id: user.id,
        uid: user.uid,
        username: user.username ?? null,
        email: user.email,
        phone: user.phone,
        fullName: user.fullName,
        role: user.role,
        emailVerified: user.emailVerified,
        trialUsed: user.trialUsed,
      },
      device: deviceResult.device,
      token,
    });
  } catch (err) {
    if (err instanceof DeviceLimitError) {
      return res.status(err.statusCode).json({
        error: err.message,
        code: err.code,
        activeDevices: err.activeDevices,
        maxDevices: err.maxDevices,
        planName: err.planName,
      });
    }
    console.error('Login error:', err);
    res.status(500).json({ error: 'Sign in failed' });
  }
});

router.post('/logout', async (req, res) => {
  try {
    const cookieToken = req.cookies?.[SESSION_COOKIE_NAME];
    const authHeader = req.headers.authorization;
    const bearerToken = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
    const token = bearerToken || cookieToken;
    if (token) {
      const decoded = verifySessionToken(token);
      if (decoded?.sid) {
        await revokeSessionById(decoded.sid);
      }
    }
  } catch {
    // Proceed clearing cookie even if token decode fails
  }
  res.clearCookie(SESSION_COOKIE_NAME, getSessionCookieOptions(req));
  res.json({ ok: true });
});

router.get('/me', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = req.currentUser!;
    const wallet = await ensureUserWallet(user.id);

    const activeSubs = await db
      .select({
        subscription: subscriptions,
        package: packages,
      })
      .from(subscriptions)
      .innerJoin(packages, eq(subscriptions.packageId, packages.id))
      .where(and(eq(subscriptions.userId, user.id), eq(subscriptions.status, 'active')))
      .orderBy(desc(subscriptions.expiresAt))
      .limit(1);

    let activeSubscription = null;
    if (activeSubs[0]) {
      const sub = activeSubs[0].subscription;
      if (new Date(sub.expiresAt) > new Date()) {
        activeSubscription = { ...sub, package: activeSubs[0].package };
      } else {
        await db.update(subscriptions).set({ status: 'expired' }).where(eq(subscriptions.id, sub.id));
      }
    }

    const devices = await db
      .select()
      .from(userDevices)
      .where(and(eq(userDevices.userId, user.id), eq(userDevices.isRevoked, false)))
      .orderBy(desc(userDevices.lastActiveAt));

    const unreadNotifications = await db
      .select()
      .from(notifications)
      .where(or(eq(notifications.userId, user.id), isNull(notifications.userId)))
      .orderBy(desc(notifications.createdAt))
      .limit(10);

    res.json({
      user,
      wallet,
      activeSubscription,
      devices,
      notifications: unreadNotifications,
    });
  } catch (err) {
    console.error('/auth/me error:', err);
    res.status(500).json({ error: 'Failed to load profile' });
  }
});

router.patch('/profile', requireAuth, async (req: AuthRequest, res) => {
  try {
    const { fullName, username, phone, avatarUrl } = req.body || {};
    const updates: Record<string, unknown> = { updatedAt: new Date() };
    if (typeof fullName === 'string' && fullName.trim().length >= 2) {
      updates.fullName = fullName.trim();
    }

    if (typeof username === 'string') {
      const trimmedUsername = username.trim();
      if (trimmedUsername.length > 0) {
        const validation = validateUsername(trimmedUsername);
        if (!validation.valid) {
          return res.status(400).json({ error: validation.error || 'Invalid username' });
        }
        const available = await isUsernameAvailable(validation.normalized, req.currentUser!.id);
        if (!available) {
          return res.status(409).json({ error: 'That username is already taken' });
        }
        updates.username = validation.normalized;
      }
    }

    if (typeof phone === 'string') {
      const nextPhone = phone.trim() || null;
      if (nextPhone) {
        const [dupPhone] = await db
          .select({ id: users.id })
          .from(users)
          .where(and(eq(users.phone, nextPhone), ne(users.id, req.currentUser!.id)));
        if (dupPhone) {
          return res.status(409).json({ error: 'Phone number is already linked to another account' });
        }
      }
      updates.phone = nextPhone;
    }

    if (typeof avatarUrl === 'string') {
      updates.avatarUrl = avatarUrl.trim();
    }

    const updated = await withUserDeviceLock(req.currentUser!.id, async () => {
      if (typeof updates.username === 'string') {
        const stillAvailable = await isUsernameAvailable(updates.username, req.currentUser!.id);
        if (!stillAvailable) {
          const dupErr: any = new Error('Duplicate username');
          dupErr.code = '23505';
          throw dupErr;
        }
      }
      const [row] = await db
        .update(users)
        .set(updates)
        .where(eq(users.id, req.currentUser!.id))
        .returning();
      return row;
    });

    res.json({
      user: {
        id: updated.id,
        uid: updated.uid,
        username: updated.username ?? null,
        email: updated.email,
        phone: updated.phone,
        fullName: updated.fullName,
        avatarUrl: updated.avatarUrl,
        role: updated.role,
        emailVerified: updated.emailVerified,
        trialUsed: updated.trialUsed,
      },
    });
  } catch (err: any) {
    if (err?.code === '23505') {
      return res.status(409).json({ error: 'Username or phone number is already linked to another account' });
    }
    res.status(500).json({ error: 'Failed to update profile' });
  }
});

router.post('/verify-email/request', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = req.currentUser!;
    const verifyRateKey = `verify_email_req:${user.id}`;
    const verifyRate = checkRateLimit(verifyRateKey, 10, 15 * 60 * 1000);
    if (verifyRate.blocked) {
      return res.status(429).json({
        error: `Too many verification requests. Please retry in ${verifyRate.retryAfterSeconds}s.`,
        retryAfterSeconds: verifyRate.retryAfterSeconds,
      });
    }
    recordRateAttempt(verifyRateKey);

    if (!user.email) {
      return res.status(400).json({ error: 'No email address associated with this account' });
    }
    if (user.emailVerified) {
      return res.json({ alreadyVerified: true });
    }

    const token = crypto.randomBytes(24).toString('hex');
    await db.insert(emailVerifications).values({
      userId: user.id,
      token,
      expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000),
    });

    const smtpConfigured = Boolean(process.env.SMTP_HOST && process.env.SMTP_USER);
    res.json({
      sent: smtpConfigured,
      message: smtpConfigured
        ? 'Verification email dispatched.'
        : 'SMTP is not configured in environment; verification token generated for direct verification.',
      verificationToken: shouldExposeDevToken(smtpConfigured) ? token : undefined,
    });
  } catch (err) {
    console.error('verify-email/request error:', err);
    res.status(500).json({ error: 'Failed to create verification token' });
  }
});

router.post('/verify-email/confirm', async (req, res) => {
  try {
    const verifyConfirmKey = `verify_email_confirm:${req.ip || 'unknown'}`;
    const rate = checkRateLimit(verifyConfirmKey, 15, 15 * 60 * 1000);
    if (rate.blocked) {
      return res.status(429).json({
        error: `Too many verification attempts. Please retry in ${rate.retryAfterSeconds}s.`,
        retryAfterSeconds: rate.retryAfterSeconds,
      });
    }

    const { token } = req.body || {};
    if (!token || typeof token !== 'string') {
      recordRateAttempt(verifyConfirmKey);
      return res.status(400).json({ error: 'Verification token is required' });
    }

    const [record] = await db
      .select()
      .from(emailVerifications)
      .where(eq(emailVerifications.token, token));

    if (!record || record.verifiedAt || new Date(record.expiresAt) < new Date()) {
      recordRateAttempt(verifyConfirmKey);
      return res.status(400).json({ error: 'Verification token is invalid or expired' });
    }

    clearRateAttempts(verifyConfirmKey);
    await db.transaction(async (tx) => {
      await tx
        .update(emailVerifications)
        .set({ verifiedAt: new Date() })
        .where(eq(emailVerifications.id, record.id));
      await tx
        .update(users)
        .set({ emailVerified: true, updatedAt: new Date() })
        .where(eq(users.id, record.userId));
    });

    res.json({ verified: true });
  } catch (err) {
    res.status(500).json({ error: 'Email verification failed' });
  }
});

router.post('/password-reset/request', async (req, res) => {
  try {
    const { email } = req.body || {};
    if (!email || typeof email !== 'string') {
      return res.status(400).json({ error: 'Email address is required' });
    }

    const normalizedEmail = email.trim().toLowerCase();
    const rateKey = `pwd_reset_req:${req.ip || 'unknown'}:${normalizedEmail}`;
    const rate = checkRateLimit(rateKey, 10, 15 * 60 * 1000);
    if (rate.blocked) {
      return res.status(429).json({
        error: `Too many password reset requests. Please retry in ${rate.retryAfterSeconds}s.`,
        retryAfterSeconds: rate.retryAfterSeconds,
      });
    }
    recordRateAttempt(rateKey);

    const [user] = await db.select().from(users).where(eq(users.email, normalizedEmail));
    if (!user) {
      return res.json({
        ok: true,
        message: 'If an account exists for that email, a reset link has been generated.',
      });
    }

    const token = crypto.randomBytes(24).toString('hex');
    await db.insert(passwordResets).values({
      userId: user.id,
      token,
      expiresAt: new Date(Date.now() + 60 * 60 * 1000),
    });

    const smtpConfigured = Boolean(process.env.SMTP_HOST && process.env.SMTP_USER);
    res.json({
      ok: true,
      sent: smtpConfigured,
      message: smtpConfigured
        ? 'Password reset instructions sent to your email.'
        : 'SMTP is not configured; reset token issued for testing/direct reset.',
      resetToken: shouldExposeDevToken(smtpConfigured) ? token : undefined,
    });
  } catch (err) {
    res.status(500).json({ error: 'Failed to request password reset' });
  }
});

router.post('/password-reset/confirm', async (req, res) => {
  try {
    const rateKey = `pwd_reset_confirm:${req.ip || 'unknown'}`;
    const rate = checkRateLimit(rateKey, 15, 15 * 60 * 1000);
    if (rate.blocked) {
      return res.status(429).json({
        error: `Too many password reset attempts. Please retry in ${rate.retryAfterSeconds}s.`,
        retryAfterSeconds: rate.retryAfterSeconds,
      });
    }

    const { token, newPassword } = req.body || {};
    if (!token || typeof token !== 'string' || !newPassword) {
      recordRateAttempt(rateKey);
      return res.status(400).json({ error: 'Valid token and new password are required' });
    }

    const passwordError = validateStrongPassword(String(newPassword), 8);
    if (passwordError) {
      return res.status(400).json({ error: passwordError });
    }

    const [record] = await db.select().from(passwordResets).where(eq(passwordResets.token, token));
    if (!record || record.usedAt || new Date(record.expiresAt) < new Date()) {
      recordRateAttempt(rateKey);
      return res.status(400).json({ error: 'Reset token is invalid or expired' });
    }

    clearRateAttempts(rateKey);
    const [targetUser] = await db.select().from(users).where(eq(users.id, record.userId));
    const passwordHash = await bcrypt.hash(String(newPassword), BCRYPT_ROUNDS);
    await db.transaction(async (tx) => {
      await tx.update(passwordResets).set({ usedAt: new Date() }).where(eq(passwordResets.id, record.id));
      await tx
        .update(users)
        .set({
          passwordHash,
          emailVerified: targetUser?.email ? true : targetUser?.emailVerified ?? false,
          updatedAt: new Date(),
        })
        .where(eq(users.id, record.userId));
    });

    await revokeAllUserSessions(record.userId);

    res.json({ ok: true, message: 'Password updated successfully.' });
  } catch (err) {
    res.status(500).json({ error: 'Password reset failed' });
  }
});

router.get('/devices', requireAuth, async (req: AuthRequest, res) => {
  const rows = await db
    .select()
    .from(userDevices)
    .where(eq(userDevices.userId, req.currentUser!.id))
    .orderBy(desc(userDevices.lastActiveAt));
  const policy = await resolveEffectiveDevicePolicy(db, req.currentUser!.id, req.currentUser!.role);
  const activeDeviceCount = rows.filter((d) => !d.isRevoked).length;
  res.json({
    devices: rows,
    activeDeviceCount,
    maxDevices: policy.maxDevices,
    planName: policy.planName,
  });
});

router.delete('/devices/:id', requireAuth, async (req: AuthRequest, res) => {
  const deviceId = Number(req.params.id);
  if (!Number.isInteger(deviceId) || deviceId <= 0) {
    return res.status(400).json({ error: 'Invalid device ID' });
  }
  const [updated] = await db
    .update(userDevices)
    .set({ isRevoked: true })
    .where(and(eq(userDevices.id, deviceId), eq(userDevices.userId, req.currentUser!.id)))
    .returning();

  if (!updated) {
    return res.status(404).json({ error: 'Device not found' });
  }

  await revokeDeviceSessions(req.currentUser!.id, deviceId);
  res.json({ device: updated });
});

// ---------------------------------------------------------------------------
// Dedicated Secure Admin Authentication & Password Management
// ---------------------------------------------------------------------------
const adminLoginSchema = z
  .object({
    email: z.string().trim().optional(),
    identifier: z.string().trim().optional(),
    password: z.string().min(1, 'Password is required'),
  })
  .refine((d) => Boolean((d.identifier || d.email || '').trim()), {
    message: 'Admin email or username is required',
  });

router.post('/admin/login', async (req, res) => {
  try {
    const parsed = adminLoginSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid credentials' });
    }

    const rawIdentifier = (parsed.data.identifier || parsed.data.email || '').trim();
    const normalized = rawIdentifier.toLowerCase();
    const rateKey = `admin_login:${req.ip || 'unknown'}:${normalized}`;
    const rateStatus = checkRateLimit(rateKey, 5, 15 * 60 * 1000);
    if (rateStatus.blocked) {
      await db.insert(systemErrorLogs).values({
        level: 'warn',
        source: 'auth',
        message: `Admin login rate-limited for ${normalized}`,
        detailsJson: { ip: req.ip || '', retryAfterSeconds: rateStatus.retryAfterSeconds },
      });
      return res.status(429).json({
        error: `Too many failed administrator sign-in attempts. Retry in ${rateStatus.retryAfterSeconds}s.`,
        retryAfterSeconds: rateStatus.retryAfterSeconds,
      });
    }

    let user: any = null;
    if (normalized.includes('@')) {
      const [foundByEmail] = await db.select().from(users).where(eq(users.email, normalized));
      user = foundByEmail || null;
    } else {
      const allUsers = await db.select().from(users);
      const matchesIdentifier = (u: typeof users.$inferSelect) => {
        const usernameVal = (u.username || '').toLowerCase();
        const emailVal = (u.email || '').toLowerCase();
        const emailLocal = emailVal.split('@')[0];
        const fullNameNorm = (u.fullName || '').trim().toLowerCase();
        return (
          (usernameVal && usernameVal === normalized) ||
          emailVal === normalized ||
          (emailLocal && emailLocal === normalized) ||
          fullNameNorm === normalized
        );
      };
      user =
        allUsers.find((u) => isAdminRole(u.role) && matchesIdentifier(u)) ||
        allUsers.find((u) => matchesIdentifier(u)) ||
        null;
    }
    const email = (user?.email || normalized).toLowerCase();
    if (!user || !user.passwordHash) {
      recordRateAttempt(rateKey);
      return res.status(401).json({ error: 'Invalid administrator credentials' });
    }

    if (!isAdminRole(user.role)) {
      recordRateAttempt(rateKey);
      await recordAuditLog({
        action: 'admin.login.denied_non_admin',
        entityType: 'user',
        entityId: user.id,
        details: { email },
        ipAddress: req.ip || '',
      });
      return res.status(403).json({
        error: 'Access denied. Only authorized platform administrators may sign in here.',
      });
    }

    if (user.status !== 'active') {
      return res.status(403).json({ error: 'Administrator account is suspended' });
    }

    const valid = await bcrypt.compare(parsed.data.password, user.passwordHash);
    if (!valid) {
      recordRateAttempt(rateKey);
      await recordAuditLog({
        action: 'admin.login.failed',
        entityType: 'user',
        entityId: user.id,
        details: { email },
        ipAddress: req.ip || '',
      });
      return res.status(401).json({ error: 'Invalid administrator email or password' });
    }

    clearRateAttempts(rateKey);
    await ensureUserWallet(user.id);
    const session = await createUserSession({
      userId: user.id,
      deviceId: null,
      userAgent: String(req.headers['user-agent'] || ''),
      ipAddress: req.ip || '',
    });
    const token = signSessionToken({
      id: user.id,
      uid: user.uid,
      role: user.role,
      sid: session.sessionId,
    });
    setSessionCookie(req, res, token);

    await recordAuditLog({
      actor: {
        id: user.id,
        uid: user.uid,
        username: user.username ?? null,
        email: user.email,
        phone: user.phone,
        fullName: user.fullName,
        avatarUrl: user.avatarUrl,
        role: user.role,
        roleId: user.roleId,
        permissions: ['*'],
        allowedWebsiteIds: user.allowedWebsiteIds ?? null,
        emailVerified: user.emailVerified,
        trialUsed: user.trialUsed,
        status: user.status,
      },
      action: 'admin.login.success',
      entityType: 'user',
      entityId: user.id,
      ipAddress: req.ip || '',
    });

    res.json({
      user: {
        id: user.id,
        uid: user.uid,
        username: user.username ?? null,
        email: user.email,
        fullName: user.fullName,
        role: user.role,
        allowedWebsiteIds: user.allowedWebsiteIds ?? null,
        emailVerified: user.emailVerified,
      },
      token,
    });
  } catch (err) {
    console.error('Admin login error:', err);
    res.status(500).json({ error: 'Administrator sign in failed' });
  }
});

router.post('/admin/password-reset/request', async (req, res) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    if (!email) {
      return res.status(400).json({ error: 'Administrator email address is required' });
    }

    const rateKey = `admin_reset:${req.ip || 'unknown'}:${email}`;
    const rate = checkRateLimit(rateKey, 5, 15 * 60 * 1000);
    if (rate.blocked) {
      return res.status(429).json({
        error: `Too many reset requests. Please wait ${rate.retryAfterSeconds}s.`,
        retryAfterSeconds: rate.retryAfterSeconds,
      });
    }
    recordRateAttempt(rateKey);

    const [user] = await db.select().from(users).where(eq(users.email, email));
    if (!user || !isAdminRole(user.role) || user.status !== 'active') {
      return res.json({
        ok: true,
        message: 'If an authorized administrator account matches that email, a reset token has been generated.',
      });
    }

    const token = crypto.randomBytes(24).toString('hex');
    await db.insert(passwordResets).values({
      userId: user.id,
      token,
      expiresAt: new Date(Date.now() + 30 * 60 * 1000),
    });

    const smtpConfigured = Boolean(process.env.SMTP_HOST && process.env.SMTP_USER);
    res.json({
      ok: true,
      sent: smtpConfigured,
      message: smtpConfigured
        ? 'Administrator password reset instructions dispatched.'
        : 'SMTP not configured; single-use admin reset token issued directly.',
      resetToken: shouldExposeDevToken(smtpConfigured) ? token : undefined,
    });
  } catch (err) {
    console.error('Admin password reset request error:', err);
    res.status(500).json({ error: 'Failed to request administrator password reset' });
  }
});

router.post('/admin/password-reset/confirm', async (req, res) => {
  try {
    const { token, newPassword } = req.body || {};
    if (!token || typeof token !== 'string' || !newPassword) {
      return res.status(400).json({
        error: 'Valid reset token and strong admin password (min 10 chars) are required',
      });
    }

    const passwordError = validateStrongPassword(String(newPassword), 10);
    if (passwordError) {
      return res.status(400).json({ error: passwordError });
    }

    const [record] = await db.select().from(passwordResets).where(eq(passwordResets.token, token));
    if (!record || record.usedAt || new Date(record.expiresAt) < new Date()) {
      return res.status(400).json({ error: 'Admin reset token is invalid or expired' });
    }

    const [targetUser] = await db.select().from(users).where(eq(users.id, record.userId));
    if (!targetUser || !isAdminRole(targetUser.role)) {
      return res.status(403).json({ error: 'Token does not belong to an authorized administrator' });
    }

    const passwordHash = await bcrypt.hash(String(newPassword), BCRYPT_ROUNDS);
    await db.transaction(async (tx) => {
      await tx.update(passwordResets).set({ usedAt: new Date() }).where(eq(passwordResets.id, record.id));
      await tx
        .update(users)
        .set({ passwordHash, updatedAt: new Date() })
        .where(eq(users.id, record.userId));
    });

    await revokeAllUserSessions(targetUser.id);

    await recordAuditLog({
      action: 'admin.password_reset.completed',
      entityType: 'user',
      entityId: targetUser.id,
      details: { email: targetUser.email },
      ipAddress: req.ip || '',
    });

    res.json({ ok: true, message: 'Administrator password updated successfully.' });
  } catch (err) {
    console.error('Admin password reset confirm error:', err);
    res.status(500).json({ error: 'Administrator password reset failed' });
  }
});

router.post('/admin/change-password', requireAdmin(), async (req: AuthRequest, res) => {
  try {
    const { currentPassword, newPassword } = req.body || {};
    if (!currentPassword || !newPassword) {
      return res.status(400).json({
        error: 'Current password and new password (minimum 8 characters) are required',
      });
    }

    const passwordError = validateStrongPassword(String(newPassword), 8);
    if (passwordError) {
      return res.status(400).json({ error: passwordError });
    }

    const [user] = await db.select().from(users).where(eq(users.id, req.currentUser!.id));
    if (!user || !user.passwordHash) {
      return res.status(400).json({ error: 'Password authentication is not configured for this account' });
    }

    const valid = await bcrypt.compare(String(currentPassword), user.passwordHash);
    if (!valid) {
      return res.status(401).json({ error: 'Current password is incorrect' });
    }

    const passwordHash = await bcrypt.hash(String(newPassword), BCRYPT_ROUNDS);
    await db
      .update(users)
      .set({ passwordHash, updatedAt: new Date() })
      .where(eq(users.id, user.id));

    await revokeAllUserSessions(user.id, req.sessionId);

    await recordAuditLog({
      actor: req.currentUser,
      action: 'admin.password_changed',
      entityType: 'user',
      entityId: user.id,
      ipAddress: req.ip || '',
    });

    res.json({ ok: true, message: 'Password changed successfully.' });
  } catch (err) {
    console.error('Admin change-password error:', err);
    res.status(500).json({ error: 'Failed to update password' });
  }
});

router.patch('/admin/profile', requireAdmin(), async (req: AuthRequest, res) => {
  try {
    const parsed = adminChangeProfileSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({
        error: parsed.error.issues[0]?.message || 'Invalid administrator profile details',
      });
    }

    const [user] = await db.select().from(users).where(eq(users.id, req.currentUser!.id));
    if (!user || !user.passwordHash) {
      return res.status(400).json({ error: 'Password authentication is not configured for this account' });
    }

    const valid = await bcrypt.compare(parsed.data.currentPassword, user.passwordHash);
    if (!valid) {
      return res.status(401).json({ error: 'Current password is incorrect' });
    }

    const updates: Record<string, unknown> = { updatedAt: new Date() };

    if (parsed.data.fullName !== undefined) {
      const nextName = parsed.data.fullName.trim();
      const allAdmins = (await db.select().from(users)).filter(
        (u) => u.id !== user.id && isAdminRole(u.role)
      );
      const nameCollision = allAdmins.some(
        (u) => (u.fullName || '').trim().toLowerCase() === nextName.toLowerCase()
      );
      if (nameCollision) {
        return res.status(409).json({ error: 'Another administrator already uses this username' });
      }
      updates.fullName = nextName;
    }

    if (parsed.data.email !== undefined) {
      const nextEmail = parsed.data.email.trim().toLowerCase();
      const [existingEmail] = await db
        .select()
        .from(users)
        .where(and(eq(users.email, nextEmail), ne(users.id, user.id)));
      if (existingEmail) {
        return res.status(409).json({ error: 'Email address is already linked to another account' });
      }
      updates.email = nextEmail;
    }

    if (parsed.data.phone !== undefined) {
      const nextPhone = parsed.data.phone ? parsed.data.phone.trim() : null;
      if (nextPhone) {
        const [existingPhone] = await db
          .select()
          .from(users)
          .where(and(eq(users.phone, nextPhone), ne(users.id, user.id)));
        if (existingPhone) {
          return res.status(409).json({ error: 'Phone number is already linked to another account' });
        }
      }
      updates.phone = nextPhone;
    }

    const [updated] = await db
      .update(users)
      .set(updates)
      .where(eq(users.id, user.id))
      .returning();

    await recordAuditLog({
      actor: req.currentUser,
      action: 'admin.profile_updated',
      entityType: 'user',
      entityId: user.id,
      details: {
        fullName: updated.fullName,
        email: updated.email,
      },
      ipAddress: req.ip || '',
    });

    flushDatabaseSync();

    res.json({
      ok: true,
      message: 'Admin username and credentials updated successfully.',
      user: {
        id: updated.id,
        uid: updated.uid,
        email: updated.email,
        phone: updated.phone,
        fullName: updated.fullName,
        avatarUrl: updated.avatarUrl,
        role: updated.role,
        allowedWebsiteIds: updated.allowedWebsiteIds ?? null,
        emailVerified: updated.emailVerified,
        status: updated.status,
      },
    });
  } catch (err: any) {
    if (err?.code === '23505') {
      return res.status(409).json({ error: 'Email or phone already exists' });
    }
    console.error('Admin profile update error:', err);
    res.status(500).json({ error: 'Failed to update admin username and email' });
  }
});

export default router;
