/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

'use strict';

/**
 * Running totals for lifetime metrics, kept apart from the rows they count.
 *
 * Audit retention deletes old `auth_events`, and deleted users take their rows with them,
 * so counting either table undercounts. Here every insert into `auth_events` adds one to
 * `event:<type>`, and every insert into `users` adds one to `users_created`. Nothing
 * subtracts.
 *
 * The totals start from the rows present when this runs. `since` is the earliest row a
 * total covers, so a deployment that pruned history before upgrading reports from that
 * date rather than claiming all time.
 *
 * Like `auth_event_chain_head`, the table only moves through the insert triggers. They run
 * as SECURITY DEFINER, so the application role needs no write access, and a guard refuses
 * any other write, a delete or a truncate.
 *
 * @type {import('sequelize-cli').Migration}
 */
module.exports = {
  async up(queryInterface) {
    await queryInterface.sequelize.transaction(async (transaction) => {
      await queryInterface.sequelize.query(
        `
        CREATE TABLE public.lifetime_totals (
          counter text NOT NULL,
          total bigint NOT NULL,
          since timestamp with time zone NOT NULL,
          CONSTRAINT lifetime_totals_pkey PRIMARY KEY (counter)
        );

        INSERT INTO public.lifetime_totals (counter, total, since)
        SELECT 'event:' || type::text, count(*), min(created_at)
        FROM public.auth_events
        GROUP BY type;

        INSERT INTO public.lifetime_totals (counter, total, since)
        SELECT 'users_created', count(*), min(created_at)
        FROM public.users
        HAVING count(*) > 0;

        CREATE FUNCTION public.lifetime_totals_add(name text, at timestamp with time zone)
        RETURNS void
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = pg_catalog, public, pg_temp
        AS $$
          INSERT INTO public.lifetime_totals AS t (counter, total, since)
          VALUES (name, 1, at)
          ON CONFLICT (counter) DO UPDATE SET total = t.total + 1;
        $$;

        REVOKE ALL ON FUNCTION public.lifetime_totals_add(text, timestamp with time zone) FROM PUBLIC;

        CREATE FUNCTION public.auth_events_count_lifetime()
        RETURNS trigger
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public, pg_temp
        AS $$
        BEGIN
          PERFORM public.lifetime_totals_add('event:' || NEW.type::text, NEW.created_at);
          RETURN NULL;
        END
        $$;

        REVOKE ALL ON FUNCTION public.auth_events_count_lifetime() FROM PUBLIC;

        CREATE FUNCTION public.users_count_lifetime()
        RETURNS trigger
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public, pg_temp
        AS $$
        BEGIN
          PERFORM public.lifetime_totals_add('users_created', NEW.created_at);
          RETURN NULL;
        END
        $$;

        REVOKE ALL ON FUNCTION public.users_count_lifetime() FROM PUBLIC;

        CREATE FUNCTION public.lifetime_totals_guard()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
          -- Depth 1 is a statement aimed at this table. The insert triggers writing it
          -- are depth 2.
          IF TG_OP IN ('DELETE', 'TRUNCATE') OR pg_trigger_depth() < 2 THEN
            RAISE EXCEPTION 'lifetime_totals: % refused, totals only move when a row is counted', TG_OP
              USING ERRCODE = 'insufficient_privilege';
          END IF;

          IF TG_OP = 'UPDATE' AND (NEW.counter <> OLD.counter OR NEW.total < OLD.total OR NEW.since <> OLD.since) THEN
            RAISE EXCEPTION 'lifetime_totals: totals only move forward'
              USING ERRCODE = 'insufficient_privilege';
          END IF;

          RETURN NEW;
        END
        $$;

        CREATE TRIGGER lifetime_totals_guard
          BEFORE INSERT OR UPDATE OR DELETE ON public.lifetime_totals
          FOR EACH ROW EXECUTE FUNCTION public.lifetime_totals_guard();

        CREATE TRIGGER lifetime_totals_no_truncate
          BEFORE TRUNCATE ON public.lifetime_totals
          FOR EACH STATEMENT EXECUTE FUNCTION public.lifetime_totals_guard();

        CREATE TRIGGER auth_events_count_lifetime
          AFTER INSERT ON public.auth_events
          FOR EACH ROW EXECUTE FUNCTION public.auth_events_count_lifetime();

        CREATE TRIGGER users_count_lifetime
          AFTER INSERT ON public.users
          FOR EACH ROW EXECUTE FUNCTION public.users_count_lifetime();
        `,
        { transaction },
      );
    });
  },

  async down(queryInterface) {
    await queryInterface.sequelize.query(`
      DROP TRIGGER IF EXISTS users_count_lifetime ON public.users;
      DROP TRIGGER IF EXISTS auth_events_count_lifetime ON public.auth_events;
      DROP TABLE IF EXISTS public.lifetime_totals;
      DROP FUNCTION IF EXISTS public.lifetime_totals_guard();
      DROP FUNCTION IF EXISTS public.users_count_lifetime();
      DROP FUNCTION IF EXISTS public.auth_events_count_lifetime();
      DROP FUNCTION IF EXISTS public.lifetime_totals_add(text, timestamp with time zone);
    `);
  },
};
