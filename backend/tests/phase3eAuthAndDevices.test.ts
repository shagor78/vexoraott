import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { eq } from 'drizzle-orm';
import { db } from '../../database/index.ts';
import { subscriptions, userDevices, users } from '../../database/schema/index.ts';
import { createApp } from '../src/app.ts';

let apiServer: http.Server;
let apiBaseUrl = '';
const createdUserIds: number[] = [];

beforeAll(async () => {
  const app = await createApp({ mountFrontend: false });
  await new Promise<void>((resolve) => {
    apiServer = app.listen(0, '127.0.0.1', () => {
      const addr = apiServer.address() as { port: number };
      apiBaseUrl = `http://127.0.0.1:${addr.port}`;
      resolve();
    });
  });
});

afterAll(async () => {
  for (const uid of createdUserIds) {
    try {
      await db.delete(users).where(eq(users.id, uid));
    } catch {
      // ignore cleanup errors
    }
  }
  await new Promise<void>((resolve) => apiServer?.close(() => resolve()));
});

describe('Phase 3E — Standalone Username Authentication', () => {
  const suffix = Date.now();

  it('validates username rules and rejects invalid or reserved usernames', async () => {
    const invalidCases = [
      'ab',
      'user name',
      'user@domain',
      '123456',
      'admin',
      'system',
      'vexora',
      'bad..name',
      '_leading',
      'trailing_',
    ];

    for (const candidate of invalidCases) {
      const checkRes = await fetch(
        `${apiBaseUrl}/api/auth/username-available?username=${encodeURIComponent(candidate)}`
      );
      expect(checkRes.status).toBe(200);
      const checkJson = await checkRes.json();
      expect(checkJson.valid).toBe(false);
      expect(checkJson.available).toBe(false);

      const regRes = await fetch(`${apiBaseUrl}/api/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          fullName: 'Invalid User Test',
          username: candidate,
          email: `inv_${suffix}_${Math.random().toString(36).slice(2)}@vexora.test`,
          password: 'Password123!',
          activateFreeTrial: false,
        }),
      });
      expect(regRes.status).toBe(400);
    }
  });

  it('registers with standalone Username + Password (and Email/Phone), enforces case-insensitive uniqueness, and blocks fullName public login', async () => {
    const usernameMixed = `Alex_TV_${suffix}`;
    const usernameLower = usernameMixed.toLowerCase();
    const email = `viewer_${suffix}@vexora.test`;
    const phone = `+88018${String(suffix).slice(-8)}`;
    const password = 'ViewerPass!2026';

    const availBefore = await fetch(
      `${apiBaseUrl}/api/auth/username-available?username=${encodeURIComponent(usernameMixed)}`
    );
    expect(availBefore.status).toBe(200);
    expect((await availBefore.json()).available).toBe(true);

    const regRes = await fetch(`${apiBaseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Unique Viewer Display Name',
        username: usernameMixed,
        email,
        phone,
        password,
        deviceFingerprint: `fp_u1_d1_${suffix}`,
        deviceName: 'Android TV',
        platform: 'Android TV',
        activateFreeTrial: false,
      }),
    });
    expect(regRes.status).toBe(201);
    const regData = await regRes.json();
    createdUserIds.push(regData.user.id);
    expect(regData.user.username).toBe(usernameLower);

    // Case-insensitive duplicate registration must fail with 409
    const dupRegRes = await fetch(`${apiBaseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Duplicate Username Attempt',
        username: usernameMixed.toUpperCase(),
        email: `dup_${suffix}@vexora.test`,
        password,
        activateFreeTrial: false,
      }),
    });
    expect(dupRegRes.status).toBe(409);

    // Availability endpoint now reports unavailable
    const availAfter = await fetch(
      `${apiBaseUrl}/api/auth/username-available?username=${encodeURIComponent(usernameMixed.toUpperCase())}`
    );
    expect((await availAfter.json()).available).toBe(false);

    // 1. Login with Username (mixed case) + Password
    const loginByUsername = await fetch(`${apiBaseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: `  ${usernameMixed.toUpperCase()}  `,
        password,
        deviceFingerprint: `fp_u1_d1_${suffix}`,
      }),
    });
    expect(loginByUsername.status).toBe(200);
    const uLoginJson = await loginByUsername.json();
    expect(uLoginJson.user.username).toBe(usernameLower);

    // 2. Login with Email + Password
    const loginByEmail = await fetch(`${apiBaseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: email.toUpperCase(),
        password,
        deviceFingerprint: `fp_u1_d1_${suffix}`,
      }),
    });
    expect(loginByEmail.status).toBe(200);

    // 3. Login with Phone + Password
    const loginByPhone = await fetch(`${apiBaseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: phone,
        password,
        deviceFingerprint: `fp_u1_d1_${suffix}`,
      }),
    });
    expect(loginByPhone.status).toBe(200);

    // 4. fullName must NEVER authenticate as username on /api/auth/login
    const loginByFullName = await fetch(`${apiBaseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: 'Unique Viewer Display Name',
        password,
        deviceFingerprint: `fp_u1_d1_${suffix}`,
      }),
    });
    expect(loginByFullName.status).toBe(401);

    // 5. Incorrect password and non-existent account return generic 401 without enumeration
    const wrongPassRes = await fetch(`${apiBaseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: usernameLower,
        password: 'WrongPassword999!',
        deviceFingerprint: `fp_u1_d1_${suffix}`,
      }),
    });
    const missingUserRes = await fetch(`${apiBaseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: `nonexistent_${suffix}`,
        password: 'WrongPassword999!',
        deviceFingerprint: `fp_u1_d1_${suffix}`,
      }),
    });
    expect(wrongPassRes.status).toBe(401);
    expect(missingUserRes.status).toBe(401);
    expect((await wrongPassRes.json()).error).toBe((await missingUserRes.json()).error);
  });

  it('supports username-only registration, legacy account login + profile username claim, and blocks suspended accounts', async () => {
    const soloUsername = `solo_tv_${suffix}`;
    const regSolo = await fetch(`${apiBaseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Solo TV User',
        username: soloUsername,
        password: 'SoloPassword!2026',
        deviceFingerprint: `fp_solo_${suffix}`,
        activateFreeTrial: false,
      }),
    });
    expect(regSolo.status).toBe(201);
    const soloJson = await regSolo.json();
    createdUserIds.push(soloJson.user.id);
    expect(soloJson.user.username).toBe(soloUsername.toLowerCase());

    // Legacy user registered without username can still log in via email and later claim a username
    const legacyEmail = `legacy_${suffix}@vexora.test`;
    const regLegacy = await fetch(`${apiBaseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Legacy User',
        email: legacyEmail,
        password: 'LegacyPass!2026',
        deviceFingerprint: `fp_legacy_${suffix}`,
        activateFreeTrial: false,
      }),
    });
    expect(regLegacy.status).toBe(201);
    const legacyJson = await regLegacy.json();
    createdUserIds.push(legacyJson.user.id);
    expect(legacyJson.user.username).toBeNull();

    const legacyEmailLogin = await fetch(`${apiBaseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: legacyEmail,
        password: 'LegacyPass!2026',
        deviceFingerprint: `fp_legacy_${suffix}`,
      }),
    });
    expect(legacyEmailLogin.status).toBe(200);

    // Duplicate claim fails with 409
    const dupClaim = await fetch(`${apiBaseUrl}/api/auth/profile`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${legacyJson.token}`,
      },
      body: JSON.stringify({ username: soloUsername.toUpperCase() }),
    });
    expect(dupClaim.status).toBe(409);

    // Valid claim succeeds and unlocks username login
    const claimedUsername = `claimed_legacy_${suffix}`;
    const okClaim = await fetch(`${apiBaseUrl}/api/auth/profile`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${legacyJson.token}`,
      },
      body: JSON.stringify({ username: claimedUsername }),
    });
    expect(okClaim.status).toBe(200);
    expect((await okClaim.json()).user.username).toBe(claimedUsername);

    const legacyUsernameLogin = await fetch(`${apiBaseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: claimedUsername,
        password: 'LegacyPass!2026',
        deviceFingerprint: `fp_legacy_${suffix}`,
      }),
    });
    expect(legacyUsernameLogin.status).toBe(200);

    // Suspended account cannot sign in
    await db.update(users).set({ status: 'suspended' }).where(eq(users.id, legacyJson.user.id));
    const suspendedLogin = await fetch(`${apiBaseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: claimedUsername,
        password: 'LegacyPass!2026',
        deviceFingerprint: `fp_legacy_${suffix}`,
      }),
    });
    expect(suspendedLogin.status).toBe(403);
  });
});

describe('Phase 3E — Subscription-Based Device Limit Enforcement & Concurrency', () => {
  const suffix = Date.now();

  it('enforces maxDevices on Starter (2 devices), allows existing device re-login, blocks 3rd device, frees slot on revoke, and isolates ownership', async () => {
    const username = `devlimit_${suffix}`;
    const reg = await fetch(`${apiBaseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Device Limit Viewer',
        username,
        email: `devlimit_${suffix}@vexora.test`,
        password: 'DevicePass!2026',
        deviceFingerprint: `dev_1_${suffix}`,
        deviceName: 'Living Room Android TV',
        platform: 'Android TV',
        activateFreeTrial: false,
      }),
    });
    expect(reg.status).toBe(201);
    const { user, token: tokenD1 } = await reg.json();
    createdUserIds.push(user.id);

    // Register a second separate user to test device deletion ownership isolation
    const otherReg = await fetch(`${apiBaseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Other Viewer',
        username: `other_${suffix}`,
        password: 'OtherPass!2026',
        deviceFingerprint: `other_dev_${suffix}`,
        activateFreeTrial: false,
      }),
    });
    expect(otherReg.status).toBe(201);
    const { user: otherUser, token: otherToken } = await otherReg.json();
    createdUserIds.push(otherUser.id);

    // Without active subscription, baseline cap is 1 device: 2nd device rejected
    const unsubD2 = await fetch(`${apiBaseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: username,
        password: 'DevicePass!2026',
        deviceFingerprint: `dev_2_${suffix}`,
        deviceName: 'Bedroom Phone',
        platform: 'Android',
      }),
    });
    expect(unsubD2.status).toBe(403);
    const unsubD2Json = await unsubD2.json();
    expect(unsubD2Json.code).toBe('DEVICE_LIMIT_REACHED');
    expect(unsubD2Json.maxDevices).toBe(1);

    // Upgrade to Starter plan (maxDevices = 2)
    await fetch(`${apiBaseUrl}/api/wallet/topup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokenD1}` },
      body: JSON.stringify({ amountCents: 10000, referenceKey: `topup_dl_${suffix}` }),
    });
    const pkgsJson = await (await fetch(`${apiBaseUrl}/api/packages`)).json();
    const starterPkg = pkgsJson.packages.find((p: any) => p.slug === 'starter');
    expect(starterPkg.maxDevices).toBe(2);

    const subRes = await fetch(`${apiBaseUrl}/api/subscriptions/subscribe`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokenD1}` },
      body: JSON.stringify({ packageId: starterPkg.id, paymentMethod: 'wallet' }),
    });
    expect(subRes.status).toBe(201);

    // 2nd device login now succeeds (2/2)
    const loginD2 = await fetch(`${apiBaseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: username,
        password: 'DevicePass!2026',
        deviceFingerprint: `dev_2_${suffix}`,
        deviceName: 'Bedroom Phone',
        platform: 'Android',
      }),
    });
    expect(loginD2.status).toBe(200);
    const { token: tokenD2 } = await loginD2.json();

    // Existing device #1 re-login at full capacity (2/2) succeeds WITHOUT consuming another slot
    const reloginD1 = await fetch(`${apiBaseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: username,
        password: 'DevicePass!2026',
        deviceFingerprint: `dev_1_${suffix}`,
        deviceName: 'Living Room Android TV',
        platform: 'Android TV',
      }),
    });
    expect(reloginD1.status).toBe(200);

    // 3rd distinct device is rejected cleanly with DEVICE_LIMIT_REACHED
    const loginD3Blocked = await fetch(`${apiBaseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: username,
        password: 'DevicePass!2026',
        deviceFingerprint: `dev_3_${suffix}`,
        deviceName: 'Desktop Browser',
        platform: 'Web',
      }),
    });
    expect(loginD3Blocked.status).toBe(403);
    const d3BlockedJson = await loginD3Blocked.json();
    expect(d3BlockedJson.code).toBe('DEVICE_LIMIT_REACHED');
    expect(d3BlockedJson.activeDevices).toBe(2);
    expect(d3BlockedJson.maxDevices).toBe(2);
    expect(loginD3Blocked.headers.get('set-cookie')).toBeNull();

    // Inspect active devices
    const devListRes = await fetch(`${apiBaseUrl}/api/auth/devices`, {
      headers: { Authorization: `Bearer ${tokenD1}` },
    });
    expect(devListRes.status).toBe(200);
    const devListJson = await devListRes.json();
    expect(devListJson.activeDeviceCount).toBe(2);
    expect(devListJson.maxDevices).toBe(2);
    const device2Row = devListJson.devices.find(
      (d: any) => d.deviceIdentifier === `dev_2_${suffix}`
    );
    expect(device2Row).toBeDefined();

    // Unauthorized user cannot revoke device belonging to first user
    const unauthRevoke = await fetch(`${apiBaseUrl}/api/auth/devices/${device2Row.id}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${otherToken}` },
    });
    expect(unauthRevoke.status).toBe(404);

    // Owner revokes Device #2 -> slot opens up for Device #3
    const ownerRevoke = await fetch(`${apiBaseUrl}/api/auth/devices/${device2Row.id}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${tokenD2}` },
    });
    expect(ownerRevoke.status).toBe(200);
    expect((await ownerRevoke.json()).device.isRevoked).toBe(true);

    const loginD3Allowed = await fetch(`${apiBaseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: username,
        password: 'DevicePass!2026',
        deviceFingerprint: `dev_3_${suffix}`,
        deviceName: 'Desktop Browser',
        platform: 'Web',
      }),
    });
    expect(loginD3Allowed.status).toBe(200);

    // Attempting to re-login with revoked Device #2 while at 2/2 capacity is also rejected
    const revokedD2Retry = await fetch(`${apiBaseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: username,
        password: 'DevicePass!2026',
        deviceFingerprint: `dev_2_${suffix}`,
      }),
    });
    expect(revokedD2Retry.status).toBe(403);
  });

  it('prevents concurrent login race conditions from exceeding subscription maxDevices', async () => {
    const username = `race_${suffix}`;
    const reg = await fetch(`${apiBaseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Race Condition Viewer',
        username,
        password: 'RacePassword!2026',
        deviceFingerprint: `race_d1_${suffix}`,
        activateFreeTrial: false,
      }),
    });
    expect(reg.status).toBe(201);
    const { user, token } = await reg.json();
    createdUserIds.push(user.id);

    // Upgrade to Starter (maxDevices = 2)
    await fetch(`${apiBaseUrl}/api/wallet/topup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ amountCents: 10000, referenceKey: `topup_race_${suffix}` }),
    });
    const pkgsJson = await (await fetch(`${apiBaseUrl}/api/packages`)).json();
    const starterPkg = pkgsJson.packages.find((p: any) => p.slug === 'starter');
    await fetch(`${apiBaseUrl}/api/subscriptions/subscribe`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ packageId: starterPkg.id, paymentMethod: 'wallet' }),
    });

    // Already 1 active device (race_d1). Fire 5 concurrent new-device logins at once;
    // at most 1 of the 5 should succeed (total capped strictly at 2).
    const concurrentResults = await Promise.all(
      [2, 3, 4, 5, 6].map((idx) =>
        fetch(`${apiBaseUrl}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            identifier: username,
            password: 'RacePassword!2026',
            deviceFingerprint: `race_d${idx}_${suffix}`,
            deviceName: `TV Device ${idx}`,
            platform: 'Android TV',
          }),
        })
      )
    );

    const okCount = concurrentResults.filter((r) => r.status === 200).length;
    const blockedCount = concurrentResults.filter((r) => r.status === 403).length;
    expect(okCount).toBe(1);
    expect(blockedCount).toBe(4);

    const activeInDb = await db
      .select()
      .from(userDevices)
      .where(eq(userDevices.userId, user.id));
    expect(activeInDb.filter((d) => !d.isRevoked)).toHaveLength(2);
  });

  it('expires past-due subscriptions automatically and enforces 1-device limit fallback', async () => {
    const username = `expired_${suffix}`;
    const reg = await fetch(`${apiBaseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Expired Plan Viewer',
        username,
        password: 'ExpiredPass!2026',
        deviceFingerprint: `exp_d1_${suffix}`,
        activateFreeTrial: true,
      }),
    });
    expect(reg.status).toBe(201);
    const { user } = await reg.json();
    createdUserIds.push(user.id);

    // Force-expire the trial subscription in DB
    await db
      .update(subscriptions)
      .set({ expiresAt: new Date(Date.now() - 60_000) })
      .where(eq(subscriptions.userId, user.id));

    // Existing device 1 still logs in cleanly (1/1 baseline) so user can renew
    const d1Res = await fetch(`${apiBaseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: username,
        password: 'ExpiredPass!2026',
        deviceFingerprint: `exp_d1_${suffix}`,
      }),
    });
    expect(d1Res.status).toBe(200);

    // Second device rejected cleanly with 403 DEVICE_LIMIT_REACHED
    const d2Res = await fetch(`${apiBaseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: username,
        password: 'ExpiredPass!2026',
        deviceFingerprint: `exp_d2_${suffix}`,
      }),
    });
    expect(d2Res.status).toBe(403);
    expect((await d2Res.json()).code).toBe('DEVICE_LIMIT_REACHED');
  });
});

describe('Phase 3E — Frontend Auth UI, Account UI & Android TV Readiness Checks', () => {
  it('supports Username, Email, or Phone identifier input and preserves TV focus / no QR login', () => {
    const authPagesSrc = fs.readFileSync(
      path.resolve(process.cwd(), 'frontend/src/pages/AuthPages.tsx'),
      'utf8'
    );
    const accountPagesSrc = fs.readFileSync(
      path.resolve(process.cwd(), 'frontend/src/pages/AccountPages.tsx'),
      'utf8'
    );

    expect(authPagesSrc).toContain('Username, Email, or Phone');
    expect(authPagesSrc).toContain('signupUsername');
    expect(authPagesSrc).toContain('DEVICE_LIMIT_REACHED');
    expect(authPagesSrc).toContain('capabilities.isTv');
    expect(authPagesSrc).toContain('enterKeyHint');
    expect(authPagesSrc).not.toMatch(/qr.?login|QRCode/i);

    expect(accountPagesSrc).toContain('Set a unique username');
    expect(accountPagesSrc).toContain('Active Devices:');
  });

  it('locks /login and /register viewport without Footer and completely removes Firebase/Google auth', async () => {
    const appSrc = fs.readFileSync(
      path.resolve(process.cwd(), 'frontend/src/App.tsx'),
      'utf8'
    );
    const authPagesSrc = fs.readFileSync(
      path.resolve(process.cwd(), 'frontend/src/pages/AuthPages.tsx'),
      'utf8'
    );
    const authCtxSrc = fs.readFileSync(
      path.resolve(process.cwd(), 'frontend/src/context/AuthContext.tsx'),
      'utf8'
    );

    expect(appSrc).toContain("const isAuthRoute = pathname === '/login' || pathname === '/register'");
    expect(appSrc).toContain("h-dvh overflow-hidden overscroll-none");
    expect(appSrc).toContain("{!isAdminRoute && !isAuthRoute && <Footer navigate={navigate} />}");
    expect(authPagesSrc).toContain("html.style.overflow = 'hidden'");
    expect(authPagesSrc).toContain("body.style.overflow = 'hidden'");
    expect(authPagesSrc).not.toContain('min-h-screen w-full items-center');
    expect(authPagesSrc).not.toMatch(/Continue with Google|handleGoogleAuth|GoogleMark/i);
    expect(authCtxSrc).not.toMatch(/firebase|loginWithGoogle|getRedirectResult|signInWithPopup|signInWithRedirect/i);

    // /api/auth/google must be gone (404)
    const googleRes = await fetch(`${apiBaseUrl}/api/auth/google`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ idToken: 'should-not-exist' }),
    });
    expect(googleRes.status).toBe(404);

    // Weak passwords must be rejected on registration
    const weakRegRes = await fetch(`${apiBaseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Weak Password Test',
        username: `weak_${Date.now()}`,
        password: 'password',
        activateFreeTrial: false,
      }),
    });
    expect(weakRegRes.status).toBe(400);
  });

  it('enforces server-side user_sessions revocation on logout and device removal, supports null-password account setup, and rate-limits failed logins', async () => {
    const { userSessions, wallets } = await import('../../database/schema/index.ts');
    const suffix = Date.now();
    const email = `local_sec_${suffix}@vexora.test`;
    const username = `localsec_${suffix}`;
    const strongPass = 'StrongPass!2026';

    const regRes = await fetch(`${apiBaseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Local Security User',
        username,
        email,
        password: strongPass,
        deviceFingerprint: `sec_d1_${suffix}`,
        activateFreeTrial: false,
      }),
    });
    expect(regRes.status).toBe(201);
    const regJson = await regRes.json();
    const userId = regJson.user.id;
    createdUserIds.push(userId);

    // Session exists in DB and authenticates /api/auth/me
    const sessionRows = await db
      .select()
      .from(userSessions)
      .where(eq(userSessions.userId, userId));
    expect(sessionRows.length).toBe(1);
    expect(sessionRows[0].revokedAt).toBeNull();

    const meBeforeLogout = await fetch(`${apiBaseUrl}/api/auth/me`, {
      headers: { Authorization: `Bearer ${regJson.token}` },
    });
    expect(meBeforeLogout.status).toBe(200);

    // Logout immediately revokes the session so the same JWT stops working
    const logoutRes = await fetch(`${apiBaseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${regJson.token}` },
    });
    expect(logoutRes.status).toBe(200);

    const meAfterLogout = await fetch(`${apiBaseUrl}/api/auth/me`, {
      headers: { Authorization: `Bearer ${regJson.token}` },
    });
    expect(meAfterLogout.status).toBe(401);

    // Simulate legacy passwordless (password_hash IS NULL) user with existing wallet balance
    const legacyEmail = `nopwd_${suffix}@vexora.test`;
    const [legacyUser] = await db
      .insert(users)
      .values({
        uid: `legacy_nopwd_${suffix}`,
        email: legacyEmail,
        passwordHash: null,
        fullName: 'Legacy Passwordless User',
        role: 'user',
        emailVerified: true,
        status: 'active',
      })
      .returning();
    createdUserIds.push(legacyUser.id);

    const [legacyWallet] = await db
      .insert(wallets)
      .values({ userId: legacyUser.id, balanceCents: 2500, currency: 'USD' })
      .returning();
    expect(legacyWallet.balanceCents).toBe(2500);

    // Login before password setup returns clear PASSWORD_SETUP_REQUIRED response
    const preSetupLogin = await fetch(`${apiBaseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ identifier: legacyEmail, password: 'AnyPassword1!' }),
    });
    expect(preSetupLogin.status).toBe(401);
    expect((await preSetupLogin.json()).code).toBe('PASSWORD_SETUP_REQUIRED');

    // Request password reset token and set a new password
    const resetReq = await fetch(`${apiBaseUrl}/api/auth/password-reset/request`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: legacyEmail }),
    });
    expect(resetReq.status).toBe(200);
    const resetReqJson = await resetReq.json();
    expect(resetReqJson.resetToken).toBeTruthy();

    // Weak password rejected on reset confirm
    const weakReset = await fetch(`${apiBaseUrl}/api/auth/password-reset/confirm`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: resetReqJson.resetToken, newPassword: 'weak' }),
    });
    expect(weakReset.status).toBe(400);

    // Strong password succeeds and preserves user ID and wallet balance
    const setupConfirm = await fetch(`${apiBaseUrl}/api/auth/password-reset/confirm`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: resetReqJson.resetToken, newPassword: 'NewStrongPass!2026' }),
    });
    expect(setupConfirm.status).toBe(200);

    const postSetupLogin = await fetch(`${apiBaseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: legacyEmail,
        password: 'NewStrongPass!2026',
        deviceFingerprint: `nopwd_d1_${suffix}`,
      }),
    });
    expect(postSetupLogin.status).toBe(200);
    const postSetupJson = await postSetupLogin.json();
    expect(postSetupJson.user.id).toBe(legacyUser.id);

    const [walletAfter] = await db
      .select()
      .from(wallets)
      .where(eq(wallets.userId, legacyUser.id));
    expect(walletAfter.balanceCents).toBe(2500);

    // Revoking the device immediately invalidates the active session linked to that device
    const devList = await (
      await fetch(`${apiBaseUrl}/api/auth/devices`, {
        headers: { Authorization: `Bearer ${postSetupJson.token}` },
      })
    ).json();
    expect(devList.devices.length).toBeGreaterThanOrEqual(1);
    const delRes = await fetch(`${apiBaseUrl}/api/auth/devices/${devList.devices[0].id}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${postSetupJson.token}` },
    });
    expect(delRes.status).toBe(200);
    const meAfterDeviceRevoke = await fetch(`${apiBaseUrl}/api/auth/me`, {
      headers: { Authorization: `Bearer ${postSetupJson.token}` },
    });
    expect(meAfterDeviceRevoke.status).toBe(401);

    // Brute-force login rate limiter blocks after 10 failed attempts with 429
    const bruteId = `brute_${suffix}`;
    let lastStatus = 0;
    for (let i = 0; i < 11; i++) {
      const attempt = await fetch(`${apiBaseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ identifier: bruteId, password: 'WrongPassword1!' }),
      });
      lastStatus = attempt.status;
    }
    expect(lastStatus).toBe(429);
  });
});
