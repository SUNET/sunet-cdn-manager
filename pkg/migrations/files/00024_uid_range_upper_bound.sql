-- +goose up

-- Give service UID ranges an upper bound. Cache nodes run each service's
-- containers with the IDs in its range as plain UIDs and GIDs, so they must
-- stay well inside the 32-bit range Linux can represent. The bound is
-- exclusive: the last usable UID is 1999999999, and with 10000 IDs per
-- service the space from the base at 1000010000 holds exactly 99999 ranges.
-- Every range allocated so far sits far below the bound.
--
-- PostgreSQL cannot change the expression of an existing CHECK constraint,
-- so it is dropped and added again. The new one keeps the name PostgreSQL
-- generated for the unnamed constraint in 00001_init.sql, so anything
-- already referring to that name stays valid.
ALTER TABLE services DROP CONSTRAINT services_uid_range_check;
ALTER TABLE services ADD CONSTRAINT services_uid_range_check CHECK (uid_range <@ int8range(1000010000, 2000000000));
