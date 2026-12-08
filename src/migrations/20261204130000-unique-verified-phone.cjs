/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

'use strict';

/**
 * Phone numbers are unique only once verified. A unique constraint over every row let anyone
 * register a stranger's number on an account of their own without proving it, and the
 * number's owner could then never add it. Any number of unverified rows may now hold the
 * same number; verifying it is what claims it.
 *
 * Existing data already satisfies the partial index. The down migration fails if two rows
 * hold the same number, which only this migration allows.
 *
 * @type {import('sequelize-cli').Migration}
 */
module.exports = {
  async up(queryInterface) {
    await queryInterface.sequelize.query(`
      CREATE UNIQUE INDEX IF NOT EXISTS users_verified_phone_key
      ON public.users USING btree (phone) WHERE phone_verified = true;

      ALTER TABLE public.users DROP CONSTRAINT IF EXISTS users_phone_key;
    `);
  },

  async down(queryInterface) {
    await queryInterface.sequelize.query(`
      ALTER TABLE public.users ADD CONSTRAINT users_phone_key UNIQUE (phone);
      DROP INDEX IF EXISTS public.users_verified_phone_key;
    `);
  },
};
