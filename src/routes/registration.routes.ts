/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import { register, registerPhone, verifyRegisteredPhone } from '../controllers/registration.js';
import { createRouter } from '../lib/createRouter.js';
import {
  otpIdentityLimiter,
  otpIpLimiter,
  otpPhoneTargetLimiter,
} from '../middleware/rateLimit.js';
import { requireFactorEnrollmentProof } from '../middleware/requireFactorEnrollmentProof.js';
import { ErrorSchema } from '../schemas/generic.responses.js';
import { VerifyOTPRequestSchema } from '../schemas/otp.requests.js';
import { OTPVerifyTokenSuccessSchema } from '../schemas/otp.responses.js';
import {
  RegisterPhoneRequestSchema,
  RegistrationRequestSchema,
} from '../schemas/registration.requests.js';
import {
  RegisterPhoneSuccessSchema,
  RegistrationSuccessSchema,
} from '../schemas/registration.responses.js';

const registrationRouter = createRouter('/registration');

registrationRouter.post(
  '/register',
  {
    adapter: { issues: 'registration', delivery: true },
    responseFloor: true,
    summary: 'Register a new user',
    tags: ['Registration'],
    middleware: [otpIpLimiter, otpIdentityLimiter],

    schemas: {
      body: RegistrationRequestSchema,

      response: {
        200: RegistrationSuccessSchema,
        400: ErrorSchema,
        409: ErrorSchema,
        500: ErrorSchema,
      },
    },
  },
  register,
);

registrationRouter.post(
  '/phone',
  {
    adapter: { delivery: true },
    auth: 'access',
    summary: 'Register a phone number for the authenticated user',
    description:
      'Sends a code whether or not another account holds the number, so the answer does not ' +
      'say which numbers are registered. A number another account has verified is refused at ' +
      'verification with 409.',
    tags: ['Registration'],
    middleware: [
      requireFactorEnrollmentProof,
      otpIpLimiter,
      otpIdentityLimiter,
      otpPhoneTargetLimiter,
    ],

    schemas: {
      body: RegisterPhoneRequestSchema,

      response: {
        200: RegisterPhoneSuccessSchema,
        400: ErrorSchema,
        401: ErrorSchema,
        500: ErrorSchema,
      },
    },
  },
  registerPhone,
);

registrationRouter.post(
  '/phone/verify',
  {
    middleware: [requireFactorEnrollmentProof],
    auth: 'access',
    summary: 'Verify the authenticated user phone number',
    description: 'Answers 409 when another account has already verified the number.',
    tags: ['Registration'],

    schemas: {
      body: VerifyOTPRequestSchema,

      response: {
        200: OTPVerifyTokenSuccessSchema,
        401: ErrorSchema,
        409: ErrorSchema,
        500: ErrorSchema,
      },
    },
  },
  verifyRegisteredPhone,
);

export default registrationRouter.router;
