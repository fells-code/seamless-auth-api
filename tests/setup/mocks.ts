import { afterEach, vi } from 'vitest';

// Handlers answer the request before their fire-and-forget audit logging settles, so
// supertest resolves with continuations still queued. Draining them here keeps those
// calls inside the test that caused them: otherwise one lands mid-way through the next
// test and breaks a toHaveBeenCalledTimes or a toHaveBeenNthCalledWith on a shared mock.
// A single turn is enough because the mocks resolve without real I/O.
afterEach(async () => {
  await new Promise((resolve) => setImmediate(resolve));
});

export let mockUser: any = {
  id: 'user-1',
  email: 'test@example.com',
  phone: '+14155552671',
  roles: ['user'],
};

vi.mock('../../src/models/authEvents.js', () => ({
  AuthEvent: {
    create: vi.fn(),
    findAll: vi.fn(),
    findAndCountAll: vi.fn(),
    count: vi.fn(),
  },
}));

vi.mock('../../src/models/systemConfig.js', () => ({
  SystemConfig: {
    findAll: vi.fn(),
    findByPk: vi.fn(),
    upsert: vi.fn(),
    destroy: vi.fn(),
    sequelize: {
      // The transaction object carries LOCK because the provider edits read the row
      // FOR UPDATE, so the double has to offer what the real one does.
      transaction: vi.fn((fn: any) => fn({ LOCK: { UPDATE: 'UPDATE' } })),
      query: vi.fn(async () => [{ fingerprint: '' }]),
    },
  },
}));

// Policy writes run inside SystemConfig's transaction and take an advisory lock through
// this query, so the double offers both.
vi.mock('../../src/models/policyVersions.js', () => ({
  PolicyVersion: {
    findOne: vi.fn(),
    findAll: vi.fn(async () => []),
    findByPk: vi.fn(),
    create: vi.fn(),
    sequelize: {
      query: vi.fn(async () => [[], 0]),
    },
  },
}));

vi.mock('../../src/models/policyDrafts.js', () => ({
  POLICY_DRAFT_ID: 1,
  PolicyDraft: {
    findByPk: vi.fn(),
    create: vi.fn(),
    destroy: vi.fn(async () => 0),
  },
}));

// Every admin application response lists its links, so specs that do not exercise links
// see none.
vi.mock('../../src/models/oidcClientLinks.js', () => ({
  OidcClientLink: {
    findAll: vi.fn(async () => []),
    findOne: vi.fn(async () => null),
    findOrCreate: vi.fn(),
    destroy: vi.fn(async () => 0),
  },
}));

vi.mock('../../src/models/authFailures.js', () => ({
  AuthFailure: {
    create: vi.fn(),
    // Defaults to no failures so the shared mock user is not locked out. A spec that
    // exercises lockout sets its own value, and a spec that makes this reject is
    // exercising the fail-closed path deliberately.
    count: vi.fn(() => Promise.resolve(0)),
    findAll: vi.fn(() => Promise.resolve([])),
    destroy: vi.fn(),
  },
}));

vi.mock('../../src/models/credentials.js', () => ({
  Credential: {
    findAll: vi.fn(),
    findOne: vi.fn(),
    count: vi.fn(),
    create: vi.fn(),
    update: vi.fn(),
  },
}));

vi.mock('../../src/models/webauthnChallenges.js', () => ({
  WebAuthnChallenge: {
    create: vi.fn(),
    findOne: vi.fn(),
    update: vi.fn(async () => [1]),
    destroy: vi.fn(),
  },
}));

vi.mock('../../src/models/totpCredentials.js', () => ({
  TotpCredential: {
    sequelize: {
      transaction: vi.fn((fn: any) => fn({})),
    },
    create: vi.fn(),
    findOne: vi.fn(),
    // Defaults to one affected row, the uncontended outcome of a conditional update.
    update: vi.fn(async () => [1]),
    destroy: vi.fn(),
    count: vi.fn(),
  },
}));

vi.mock('../../src/models/recoveryCodes.js', () => ({
  RecoveryCode: {
    count: vi.fn(async () => 0),
    findAll: vi.fn(async () => []),
    update: vi.fn(async () => [1]),
    destroy: vi.fn(),
    bulkCreate: vi.fn(),
    sequelize: { transaction: vi.fn(async (fn: (tx: unknown) => unknown) => fn({})) },
  },
}));

vi.mock('../../src/models/accountRecoveryRequests.js', () => ({
  AccountRecoveryRequest: {
    create: vi.fn(),
    findByPk: vi.fn(async () => null),
    findOne: vi.fn(async () => null),
    findAll: vi.fn(async () => []),
    update: vi.fn(async () => [0]),
  },
}));

vi.mock('../../src/models/oauthIdentities.js', () => ({
  OAuthIdentity: {
    create: vi.fn(),
    findAll: vi.fn(),
    findOne: vi.fn(),
    findOrCreate: vi.fn(),
    count: vi.fn(),
  },
}));

vi.mock('../../src/models/organizations.js', () => ({
  Organization: {
    sequelize: {
      transaction: vi.fn((fn: any) => fn({ LOCK: { UPDATE: 'UPDATE' } })),
    },
    create: vi.fn(),
    findAll: vi.fn(),
    findOne: vi.fn(),
    findByPk: vi.fn(),
    count: vi.fn(),
  },
}));

vi.mock('../../src/models/organizationMemberships.js', () => ({
  OrganizationMembership: {
    create: vi.fn(),
    update: vi.fn(),
    destroy: vi.fn(),
    findAll: vi.fn(async () => []),
    findOne: vi.fn(),
    count: vi.fn(),
  },
}));

vi.mock('../../src/models/organizationRoles.js', () => ({
  OrganizationRole: {
    sequelize: {
      transaction: vi.fn((fn: any) => fn({ LOCK: { UPDATE: 'UPDATE' } })),
    },
    create: vi.fn(),
    findAll: vi.fn(async ({ where }: any = {}) =>
      (where?.name?.[Symbol.for('in')] ?? []).map((name: string) => ({ name })),
    ),
    findByPk: vi.fn(),
  },
}));

vi.mock('../../src/models/permissions.js', () => ({
  Permission: {
    create: vi.fn(),
    findAll: vi.fn(async () => []),
    findOne: vi.fn(),
  },
}));

vi.mock('../../src/models/auditSinks.js', () => ({
  AuditSink: {
    create: vi.fn(),
    findAll: vi.fn(async () => []),
    findByPk: vi.fn(async () => null),
  },
}));

vi.mock('../../src/models/webhookEndpoints.js', () => ({
  WebhookEndpoint: {
    create: vi.fn(),
    findAll: vi.fn(async () => []),
    findByPk: vi.fn(async () => null),
    count: vi.fn(async () => 0),
  },
}));

vi.mock('../../src/models/webhookDeliveries.js', () => ({
  WebhookDelivery: {
    create: vi.fn(),
    findAll: vi.fn(async () => []),
    findByPk: vi.fn(async () => null),
    update: vi.fn(),
    destroy: vi.fn(async () => 0),
  },
}));

vi.mock('../../src/models/customClaims.js', () => ({
  CustomClaim: {
    create: vi.fn(),
    findAll: vi.fn(async () => []),
    findOne: vi.fn(async () => null),
    destroy: vi.fn(async () => 0),
  },
}));

vi.mock('../../src/models/loginHooks.js', () => ({
  LoginHook: {
    create: vi.fn(),
    findAll: vi.fn(async () => []),
    findByPk: vi.fn(async () => null),
    count: vi.fn(async () => 0),
  },
}));

vi.mock('../../src/models/loginHookInvocations.js', () => ({
  LoginHookInvocation: {
    create: vi.fn(),
    findAll: vi.fn(async () => []),
    destroy: vi.fn(async () => 0),
  },
}));

vi.mock('../../src/models/rolePermissions.js', () => ({
  RolePermission: {
    sequelize: {
      transaction: vi.fn((fn: any) => fn({ LOCK: { UPDATE: 'UPDATE' } })),
    },
    bulkCreate: vi.fn(),
    destroy: vi.fn(),
    findAll: vi.fn(async () => []),
  },
}));

vi.mock('../../src/models/oneTimeCodes.js', () => ({
  OneTimeCode: {
    create: vi.fn(),
    update: vi.fn(async () => [1]),
    count: vi.fn(async () => 0),
    // Defaults to claiming one code, the uncontended outcome of a matching verification.
    destroy: vi.fn(async () => 1),
  },
}));

vi.mock('../../src/models/sessions.js', () => ({
  Session: {
    create: vi.fn(),
    findAll: vi.fn(),
    findByPk: vi.fn(),
    findOne: vi.fn(),
    count: vi.fn(),
    update: vi.fn(async () => [0]),
  },
}));

vi.mock('../../src/models/users.js', () => ({
  User: {
    sequelize: {
      transaction: vi.fn((fn: any) => fn({})),
    },
    create: vi.fn(),
    // Defaults to one affected row, the uncontended outcome of a conditional update.
    update: vi.fn(async () => [1]),
    findOne: vi.fn(),
    findByPk: vi.fn(),
    findAll: vi.fn(),
    count: vi.fn(),
    save: vi.fn(),
  },
}));

vi.mock('../../src/models/userExternalIds.js', () => ({
  UserExternalId: {
    create: vi.fn(),
    findAll: vi.fn(async () => []),
    findOne: vi.fn(async () => null),
  },
}));

vi.mock('../../src/config/getSystemConfig.js', () => ({
  getSystemConfig: vi.fn(),
  invalidateSystemConfigCache: vi.fn(),
}));

vi.mock('../../src/services/sessionService.js', () => ({
  // Defaults to winning the rotation race, which is what a lone refresh does. A spec
  // exercising two concurrent refreshes sets its own value.
  claimSessionRotation: vi.fn(async () => true),
  validateAccessToken: vi.fn(),
  validateBearerToken: vi.fn(),
  validateSessionRecord: vi.fn(),
  findRefreshSessionByToken: vi.fn(),
  replayRefreshRotation: vi.fn(async () => null),
  getUserFromSession: vi.fn(),
  verifyJwtWithKid: vi.fn(),
  revokeSessionChain: vi.fn(),
  hardRevokeSession: vi.fn(),
  revokeOrphanedChildSessions: vi.fn(),
}));

vi.mock('../../src/middleware/attachAuthMiddleware.js', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('../../src/middleware/attachAuthMiddleware.js')>();

  return {
    ...actual,
    attachAuthMiddleware: () => (req: any, _res: any, next: any) => {
      // inject fake authenticated user
      req.user = {
        id: 'user-1',
        email: 'test@example.com',
        phone: '+14155552671',
        roles: ['user'],

        verified: true,
        emailVerified: true,
        phoneVerified: true,

        update: vi.fn(),
      };

      req.sessionId = 'session-1';
      req.attemptId = 'attempt-1';
      next();
    },
  };
});

vi.mock('../../src/middleware/authenticateServiceToken.js', () => ({
  // Defaults to rejecting every token; specs opt in via tests/factories/serviceTokenFactory.
  validateInternalServiceToken: vi.fn(),
  validateOidcEdgeServiceToken: vi.fn(),
}));

vi.mock('../../src/middleware/requireAdmin.js', () => ({
  requireAdmin: () =>
    Object.assign(
      (_req: any, _res: any, next: any) => {
        next();
      },
      { seamlessDeviceStepUp: true },
    ),
}));

vi.mock('../../src/middleware/rateLimit.js', () => ({
  magicLinkIpLimiter: (_req: any, _res: any, next: any) => next(),
  magicLinkEmailLimiter: (_req: any, _res: any, next: any) => next(),
  magicLinkCheckLimiter: (_req: any, _res: any, next: any) => next(),
  webauthnLoginIpLimiter: (_req: any, _res: any, next: any) => next(),
  webauthnLoginIdentityLimiter: (_req: any, _res: any, next: any) => next(),
  oauthIpLimiter: (_req: any, _res: any, next: any) => next(),
  oauthProviderLimiter: (_req: any, _res: any, next: any) => next(),
  sessionExchangeLimiter: (_req: any, _res: any, next: any) => next(),
  otpIpLimiter: (_req: any, _res: any, next: any) => next(),
  otpIdentityLimiter: (_req: any, _res: any, next: any) => next(),
  otpPhoneTargetLimiter: (_req: any, _res: any, next: any) => next(),
  dynamicRateLimit: (_req: any, _res: any, next: any) => next(),
  dynamicSlowDown: (_req: any, _res: any, next: any) => next(),
}));

vi.mock('../../src/utils/otp.js', async (importOriginal) => ({
  // The pure code helpers stay real; only the functions that store or send are doubles.
  ...(await importOriginal<typeof import('../../src/utils/otp.js')>()),
  generatePhoneOTP: vi.fn(),
  generateEmailOTP: vi.fn(),
  verifyPhoneOTP: vi.fn(),
  verifyEmailOTP: vi.fn(),
}));

// Provider requests go to the network through node:http(s) with an address guard. The
// suite answers them from a stubbed global fetch instead, the way the specs stub it, and
// tests/unit/lib/oauthProviderPolicy.spec.ts unmocks this to exercise the real socket.
vi.mock('../../src/lib/providerTransport.js', () => ({
  sendProviderRequest: vi.fn((url: URL, init: RequestInit) =>
    globalThis.fetch(url.href, { ...init, redirect: 'manual' }),
  ),
}));

vi.mock('../../src/lib/token.js', () => ({
  signEphemeralToken: vi.fn(),
  reissueEphemeralToken: vi.fn(),
  signAccessToken: vi.fn(),
  generateRefreshToken: vi.fn(),
  createRefreshTokenLookup: vi.fn(),
}));

vi.mock('bcrypt-ts', () => ({
  compareSync: vi.fn(),
  compare: vi.fn(async () => true),
  hash: vi.fn(async () => 'hashed'),
  hashSync: vi.fn(() => 'hashed'),
}));

vi.mock('../../src/services/authEventService.js', () => ({
  AuthEventService: {
    log: vi.fn(),
    logContext: vi.fn(),
    notificationSent: vi.fn(),
    refreshTokenFailed: vi.fn(),
    requestSuspicious: vi.fn(),
    requestSuspiciousContext: vi.fn(),
    serviceTokenInvalid: vi.fn(),
    loginSuccess: vi.fn(),
  },
}));

vi.mock('../../src/models/magicLinks.js', () => ({
  MagicLinkToken: {
    create: vi.fn(),
    findOne: vi.fn(),
    update: vi.fn(),
  },
}));

vi.mock('../../src/services/messagingService.js', () => ({
  sendMagicLinkEmail: vi.fn(),
  sendEnrollmentInviteEmail: vi.fn(),
  sendOTPEmail: vi.fn(),
  sendOTPSMS: vi.fn(),
  sendNoticeEmail: vi.fn(),
  sendNoticeSms: vi.fn(),
  canSendNoticeDirectly: vi.fn(() => true),
}));

vi.mock('crypto', async () => {
  const actual = await vi.importActual<typeof import('crypto')>('crypto');
  return {
    ...actual,
    // A real Buffer, deterministic so tests stay reproducible. The previous double
    // returned a bare object, which is not what randomBytes ever does, and production
    // code carried a fallback for that shape alone.
    randomBytes: vi.fn((size?: number) => Buffer.alloc(typeof size === 'number' ? size : 32, 7)),
  };
});

vi.mock('../../src/utils/utils.js', async () => {
  const actual = await vi.importActual<typeof import('../../src/utils/utils.js')>(
    '../../src/utils/utils.js',
  );

  return {
    ...actual,
    hashDeviceFingerprint: vi.fn(() => ({
      ip_hash: 'ip',
      user_agent_hash: 'ua',
    })),
  };
});

vi.mock('@simplewebauthn/server', () => ({
  generateRegistrationOptions: vi.fn(),
  verifyRegistrationResponse: vi.fn(),
  generateAuthenticationOptions: vi.fn(),
  verifyAuthenticationResponse: vi.fn(),
}));

vi.mock('base64url', () => ({
  default: {
    encode: vi.fn(() => 'encoded'),
    toBuffer: vi.fn(() => Buffer.from('buffer')),
  },
}));

vi.mock('jsonwebtoken', () => ({
  default: {
    verify: vi.fn(),
  },
}));

vi.mock('../../src/utils/secretsStore.js', () => ({
  getSecret: vi.fn(),
}));
