-- +goose up

-- Let "End all sessions" also stop logins that were already under way.
-- A login whose password check or Keycloak code exchange finished before a
-- superuser ended all of a user's sessions, and which stalled before
-- creating its session until after that, would otherwise create a session
-- the superuser never saw.
--
-- Every "End all" starts a new revocation epoch: it takes the next value of
-- session_revocation_epoch and stores it in the user's
-- sessions_revoked_epoch. A login reads the sequence's last value before it
-- checks the password or exchanges the code, when it does not yet know
-- which user is logging in, and is refused if the user's epoch is higher
-- once it holds the user's lock. Sequence values are handed out in order
-- and never reused, so no clock is involved. The sequence is shared by all
-- users, but only the user's own epoch decides: an "End all" for another
-- user does not refuse the login.
--
-- The sequence does not wrap around: at its bigint limit nextval fails
-- with an error, so "End all" would fail instead of handing out a number
-- twice. At a thousand "End all" a second that takes some 290 million
-- years.
--
-- CACHE 1, the default, is required and spelled out. With a larger cache a
-- session that calls nextval reserves a block of values and moves the last
-- value to the end of that block, ahead of the values it has handed out. A
-- login could read that end of the block, and a later "End all" could take
-- a lower value from the block and so not refuse the login.
CREATE SEQUENCE session_revocation_epoch AS bigint CACHE 1;

-- 0 is below every value the sequence hands out: no "End all" yet.
ALTER TABLE users ADD COLUMN sessions_revoked_epoch bigint NOT NULL DEFAULT 0;
