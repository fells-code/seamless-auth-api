/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

'use strict';

/**
 * One-time codes stored per attempt rather than in one slot on the user, so a send from one
 * attempt no longer replaces the code another attempt is waiting on. The old columns on
 * `users` are left in place, unread, so an instance still running the previous release
 * keeps working during a rolling deploy.
 *
 * A recovery resume code gets its own row pointing at the request it resumes, for the same
 * reason: written onto the open request, it replaced the owner's.
 *
 * @type {import('sequelize-cli').Migration}
 */
module.exports = {
  async up(queryInterface) {
    await queryInterface.sequelize.query(`
      CREATE TABLE IF NOT EXISTS public.one_time_codes (
        id uuid NOT NULL,
        "userId" uuid NOT NULL,
        channel character varying(16) NOT NULL,
        "attemptKey" character varying(255) NOT NULL,
        destination character varying(255) NOT NULL,
        "codeHash" character varying(255) NOT NULL,
        "expiresAt" timestamp with time zone NOT NULL,
        "createdAt" timestamp with time zone NOT NULL,
        "updatedAt" timestamp with time zone NOT NULL,
        CONSTRAINT one_time_codes_pkey PRIMARY KEY (id),
        CONSTRAINT "one_time_codes_userId_fkey"
          FOREIGN KEY ("userId") REFERENCES public.users(id) ON UPDATE CASCADE ON DELETE CASCADE
      );

      CREATE UNIQUE INDEX IF NOT EXISTS idx_one_time_codes_attempt
      ON public.one_time_codes USING btree ("userId", channel, "attemptKey");

      CREATE INDEX IF NOT EXISTS idx_one_time_codes_expires
      ON public.one_time_codes USING btree ("expiresAt");

      ALTER TABLE public.account_recovery_requests
      ADD COLUMN IF NOT EXISTS "resumesRequestId" uuid
        REFERENCES public.account_recovery_requests(id) ON UPDATE CASCADE ON DELETE CASCADE;
    `);
  },

  async down(queryInterface) {
    await queryInterface.sequelize.query(`
      ALTER TABLE public.account_recovery_requests DROP COLUMN IF EXISTS "resumesRequestId";
      DROP TABLE IF EXISTS public.one_time_codes;
    `);
  },
};
