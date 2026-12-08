import { UniqueConstraintError, ValidationError } from 'sequelize';
import { describe, expect, it } from 'vitest';

import { isPhoneInUseError } from '../../../src/lib/phoneInUse.js';

describe('isPhoneInUseError', () => {
  it('recognises a unique violation directly or as the cause of a wrapping error', () => {
    const unique = new UniqueConstraintError({});

    expect(isPhoneInUseError(unique)).toBe(true);
    expect(isPhoneInUseError(new Error('wrapped', { cause: unique }))).toBe(true);
  });

  it('is false for any other failure', () => {
    expect(isPhoneInUseError(new Error('db down'))).toBe(false);
    expect(isPhoneInUseError(new ValidationError('bad', []))).toBe(false);
    expect(isPhoneInUseError('not an error')).toBe(false);
    expect(isPhoneInUseError(undefined)).toBe(false);
  });

  it('stops following a chain of causes after a few links', () => {
    let error: Error = new UniqueConstraintError({});
    for (let i = 0; i < 6; i++) error = new Error(`wrap ${i}`, { cause: error });

    expect(isPhoneInUseError(error)).toBe(false);
  });
});
