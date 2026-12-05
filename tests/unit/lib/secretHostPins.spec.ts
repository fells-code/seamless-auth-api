import { beforeEach, describe, expect, it, vi } from 'vitest';

const warn = vi.fn();
vi.mock('../../../src/utils/logger.js', () => ({
  default: vi.fn(() => ({ info: vi.fn(), warn, error: vi.fn(), debug: vi.fn() })),
}));

const { checkSecretHost, secretHostProblem, secretHostsEnv } =
  await import('../../../src/lib/secretHostPins.js');

describe('secretHostProblem', () => {
  it('names the pin env after the secret', () => {
    expect(secretHostsEnv('GOOGLE_CLIENT_SECRET')).toBe('GOOGLE_CLIENT_SECRET_HOSTS');
  });

  it('admits any host while the secret is not pinned', () => {
    expect(secretHostProblem('GOOGLE_CLIENT_SECRET', 'idp.example.com', {})).toBeNull();
    expect(
      secretHostProblem('GOOGLE_CLIENT_SECRET', 'idp.example.com', {
        GOOGLE_CLIENT_SECRET_HOSTS: '  ',
      }),
    ).toBeNull();
  });

  it.each(['oauth2.googleapis.com', 'OAUTH2.googleapis.com.', 'backup.example.com'])(
    'admits a pinned host (%s)',
    (host) => {
      const env = { GOOGLE_CLIENT_SECRET_HOSTS: 'oauth2.googleapis.com, Backup.example.com.' };
      expect(secretHostProblem('GOOGLE_CLIENT_SECRET', host, env)).toBeNull();
    },
  );

  it('admits a pinned IPv6 literal with or without brackets', () => {
    const env = { IDP_CLIENT_SECRET_HOSTS: '[2001:db8::1]' };
    expect(secretHostProblem('IDP_CLIENT_SECRET', '2001:db8::1', env)).toBeNull();
    expect(secretHostProblem('IDP_CLIENT_SECRET', '[2001:db8::1]', env)).toBeNull();
  });

  it('pins a secret to nothing when its pin lists no host', () => {
    expect(
      secretHostProblem('GOOGLE_CLIENT_SECRET', 'idp.example.com', {
        GOOGLE_CLIENT_SECRET_HOSTS: ' , ',
      }),
    ).toContain('GOOGLE_CLIENT_SECRET_HOSTS');
  });

  it('refuses a host the secret is not pinned to', () => {
    expect(
      secretHostProblem('GOOGLE_CLIENT_SECRET', 'collector.example.net', {
        GOOGLE_CLIENT_SECRET_HOSTS: 'oauth2.googleapis.com',
      }),
    ).toBe('GOOGLE_CLIENT_SECRET may only be sent to the hosts in GOOGLE_CLIENT_SECRET_HOSTS');
  });
});

describe('checkSecretHost', () => {
  beforeEach(() => warn.mockClear());

  it('warns once per unpinned secret in production, naming the env var only', () => {
    const env = { NODE_ENV: 'production', A_CLIENT_SECRET: 'value-never-logged' };

    expect(checkSecretHost('A_CLIENT_SECRET', 'idp.example.com', env)).toBeNull();
    expect(checkSecretHost('A_CLIENT_SECRET', 'idp.example.com', env)).toBeNull();
    checkSecretHost('B_CLIENT_SECRET', 'idp.example.com', env);

    expect(warn).toHaveBeenCalledTimes(2);
    expect(warn.mock.calls[0][0]).toContain('A_CLIENT_SECRET_HOSTS');
    expect(warn.mock.calls.flat().join(' ')).not.toContain('value-never-logged');
  });

  it('does not warn outside production or for a pinned secret', () => {
    checkSecretHost('C_CLIENT_SECRET', 'idp.example.com', { NODE_ENV: 'development' });
    const pinned = { NODE_ENV: 'production', D_CLIENT_SECRET_HOSTS: 'idp.example.com' };
    expect(checkSecretHost('D_CLIENT_SECRET', 'idp.example.com', pinned)).toBeNull();
    expect(checkSecretHost('D_CLIENT_SECRET', 'other.example.com', pinned)).toContain(
      'D_CLIENT_SECRET_HOSTS',
    );

    expect(warn).not.toHaveBeenCalled();
  });
});
