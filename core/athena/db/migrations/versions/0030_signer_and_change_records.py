from __future__ import annotations

from alembic import op

from athena.db.roles import (
    API,
    EXECUTOR,
    SIGNER,
    grant_column_privileges,
    grant_privileges,
    revoke_column_privileges,
    revoke_privileges,
)

revision = "0030"
down_revision = "0029"
branch_labels = None
depends_on = None

CHANGE_RECORD_CREATION_COLUMNS = (
    "action",
    "target",
    "parameters",
    "finding_id",
    "advisory_revision",
    "dry_run_output",
    "dry_run_digest",
    "requester_id",
)

TABLE_GRANTS = {
    API: {
        "change_record": ("SELECT",),
        "signer_challenge": ("SELECT",),
        "approver_credential": ("SELECT",),
        "approval_grant": ("SELECT",),
    },
    SIGNER: {
        "change_record": ("SELECT",),
        "signer_challenge": ("SELECT", "INSERT"),
        "approver_credential": ("SELECT", "INSERT"),
        "approval_grant": ("SELECT", "INSERT"),
        "control_state": ("SELECT",),
    },
    EXECUTOR: {
        "change_record": ("SELECT",),
        "approval_grant": ("SELECT",),
        "control_state": ("SELECT",),
    },
}

COLUMN_GRANTS = {
    API: {"change_record": {"INSERT": CHANGE_RECORD_CREATION_COLUMNS}},
    SIGNER: {
        "change_record": {"UPDATE": ("state",)},
        "signer_challenge": {"UPDATE": ("consumed_at",)},
        "approver_credential": {"UPDATE": ("sign_count", "last_used_at", "revoked_at")},
        "approval_grant": {"UPDATE": ("state", "outcome")},
        "app_user": {"SELECT": ("id", "role", "disabled_at")},
        "finding": {"SELECT": ("id", "advisory_revision", "vulnerability_id")},
        "vulnerability": {"SELECT": ("id", "revision")},
    },
    EXECUTOR: {
        "change_record": {"UPDATE": ("state", "claimed_by_grant")},
        "approval_grant": {"UPDATE": ("state", "outcome")},
    },
}


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE change_record (
            id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            action            varchar(64) NOT NULL CHECK (action ~ '^[a-z][a-z0-9_.-]{0,63}$'),
            target            text NOT NULL CHECK (length(target) BETWEEN 1 AND 512),
            parameters        jsonb NOT NULL DEFAULT '{}'::jsonb
                              CHECK (jsonb_typeof(parameters) = 'object'),
            finding_id        uuid,
            advisory_revision integer,
            dry_run_output    jsonb NOT NULL,
            dry_run_digest    char(64) NOT NULL CHECK (dry_run_digest ~ '^[0-9a-f]{64}$'),
            requester_id      uuid NOT NULL REFERENCES app_user(id) ON DELETE RESTRICT,
            state             varchar(16) NOT NULL DEFAULT 'proposed' CHECK (state IN (
                                  'proposed', 'approved', 'applying', 'verified',
                                  'rolled_back', 'needs_human', 'failed', 'cancelled')),
            claimed_by_grant  uuid,
            created_at        timestamptz NOT NULL DEFAULT now(),
            updated_at        timestamptz NOT NULL DEFAULT now(),
            CHECK ((finding_id IS NULL) = (advisory_revision IS NULL))
        )
        """
    )
    op.execute("CREATE INDEX change_record_state ON change_record (state, created_at)")
    op.execute(
        """
        CREATE TABLE signer_challenge (
            id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            purpose          varchar(16) NOT NULL CHECK (purpose IN ('approve', 'enrol')),
            nonce            bytea NOT NULL CHECK (length(nonce) = 32),
            challenge        bytea NOT NULL UNIQUE CHECK (length(challenge) = 32),
            binding_hash     char(64) NOT NULL CHECK (binding_hash ~ '^[0-9a-f]{64}$'),
            binding          jsonb NOT NULL,
            change_record_id uuid REFERENCES change_record(id) ON DELETE RESTRICT,
            subject_user_id  uuid NOT NULL,
            created_at       timestamptz NOT NULL DEFAULT now(),
            expires_at       timestamptz NOT NULL,
            consumed_at      timestamptz,
            CHECK (expires_at > created_at),
            CHECK ((purpose = 'approve') = (change_record_id IS NOT NULL))
        )
        """
    )
    op.execute(
        """
        CREATE TABLE approver_credential (
            id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id       uuid NOT NULL REFERENCES app_user(id) ON DELETE RESTRICT,
            role          varchar(16) NOT NULL CHECK (role IN ('approver', 'admin')),
            credential_id text NOT NULL UNIQUE CHECK (length(credential_id) BETWEEN 16 AND 1400),
            public_key    bytea NOT NULL,
            algorithm     integer NOT NULL CHECK (algorithm IN (-7, -8, -257)),
            sign_count    bigint NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
            label         text,
            enrolled_by   text NOT NULL,
            created_at    timestamptz NOT NULL DEFAULT now(),
            last_used_at  timestamptz,
            revoked_at    timestamptz
        )
        """
    )
    op.execute("CREATE INDEX approver_credential_user ON approver_credential (user_id)")
    op.execute(
        """
        CREATE TABLE approval_grant (
            id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            change_record_id uuid NOT NULL REFERENCES change_record(id) ON DELETE RESTRICT,
            challenge_id     uuid NOT NULL UNIQUE REFERENCES signer_challenge(id) ON DELETE RESTRICT,
            credential_id    uuid NOT NULL REFERENCES approver_credential(id) ON DELETE RESTRICT,
            approver_id      uuid NOT NULL,
            action           varchar(64) NOT NULL,
            target           text NOT NULL,
            parameters       jsonb NOT NULL,
            dry_run_hash     char(64) NOT NULL,
            payload          text NOT NULL,
            signature        text NOT NULL,
            key_id           text NOT NULL,
            nonce            text NOT NULL UNIQUE,
            issued_at        timestamptz NOT NULL,
            expires_at       timestamptz NOT NULL,
            state            varchar(16) NOT NULL DEFAULT 'issued' CHECK (state IN (
                                 'issued', 'applying', 'consumed', 'revoked', 'expired')),
            outcome          text,
            updated_at       timestamptz NOT NULL DEFAULT now(),
            CHECK (expires_at > issued_at)
        )
        """
    )
    op.execute(
        "CREATE INDEX approval_grant_open ON approval_grant (issued_at) "
        "WHERE state IN ('issued', 'applying')"
    )
    op.execute("CREATE INDEX approval_grant_change_record ON approval_grant (change_record_id)")
    op.execute(
        "ALTER TABLE change_record ADD CONSTRAINT change_record_claimed_by_grant_fkey "
        "FOREIGN KEY (claimed_by_grant) REFERENCES approval_grant(id) ON DELETE RESTRICT"
    )

    op.execute(
        """
        CREATE FUNCTION change_record_guard() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            claimed_record uuid;
        BEGIN
            IF (NEW.id, NEW.action, NEW.target, NEW.parameters, NEW.finding_id,
                NEW.advisory_revision, NEW.dry_run_output, NEW.dry_run_digest,
                NEW.requester_id, NEW.created_at)
               IS DISTINCT FROM
               (OLD.id, OLD.action, OLD.target, OLD.parameters, OLD.finding_id,
                OLD.advisory_revision, OLD.dry_run_output, OLD.dry_run_digest,
                OLD.requester_id, OLD.created_at) THEN
                RAISE EXCEPTION 'change_record is immutable except state and claimed_by_grant'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF OLD.state IN ('verified', 'rolled_back', 'failed', 'cancelled')
               AND (NEW.state, NEW.claimed_by_grant)
                   IS DISTINCT FROM (OLD.state, OLD.claimed_by_grant) THEN
                RAISE EXCEPTION 'change_record % is final', OLD.id
                    USING ERRCODE = 'check_violation';
            END IF;
            IF NEW.claimed_by_grant IS DISTINCT FROM OLD.claimed_by_grant THEN
                IF OLD.claimed_by_grant IS NOT NULL THEN
                    RAISE EXCEPTION 'change_record % is already claimed', OLD.id
                        USING ERRCODE = 'check_violation';
                END IF;
                IF OLD.state <> 'approved' OR NEW.state <> 'applying' THEN
                    RAISE EXCEPTION 'a claim moves change_record from approved to applying'
                        USING ERRCODE = 'check_violation';
                END IF;
                SELECT change_record_id INTO claimed_record
                    FROM approval_grant WHERE id = NEW.claimed_by_grant;
                IF claimed_record IS DISTINCT FROM NEW.id THEN
                    RAISE EXCEPTION 'grant % was not issued for change_record %',
                        NEW.claimed_by_grant, NEW.id
                        USING ERRCODE = 'check_violation';
                END IF;
            END IF;
            IF NEW.state IN ('applying', 'verified', 'rolled_back', 'needs_human', 'failed')
               AND NEW.claimed_by_grant IS NULL THEN
                RAISE EXCEPTION 'change_record % must be claimed before state %', NEW.id, NEW.state
                    USING ERRCODE = 'check_violation';
            END IF;
            IF NEW.state = 'approved' AND OLD.state NOT IN ('proposed', 'approved') THEN
                RAISE EXCEPTION 'change_record % cannot return to approved', NEW.id
                    USING ERRCODE = 'check_violation';
            END IF;
            NEW.updated_at := now();
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER change_record_guard BEFORE UPDATE ON change_record "
        "FOR EACH ROW EXECUTE FUNCTION change_record_guard()"
    )
    op.execute(
        """
        CREATE FUNCTION change_record_insert_guard() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.state <> 'proposed' OR NEW.claimed_by_grant IS NOT NULL THEN
                RAISE EXCEPTION 'a change_record starts proposed and unclaimed'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER change_record_insert_guard BEFORE INSERT ON change_record "
        "FOR EACH ROW EXECUTE FUNCTION change_record_insert_guard()"
    )

    op.execute(
        """
        CREATE FUNCTION signer_challenge_guard() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF (NEW.id, NEW.purpose, NEW.nonce, NEW.challenge, NEW.binding_hash, NEW.binding,
                NEW.change_record_id, NEW.subject_user_id, NEW.created_at, NEW.expires_at)
               IS DISTINCT FROM
               (OLD.id, OLD.purpose, OLD.nonce, OLD.challenge, OLD.binding_hash, OLD.binding,
                OLD.change_record_id, OLD.subject_user_id, OLD.created_at, OLD.expires_at) THEN
                RAISE EXCEPTION 'signer_challenge is immutable except consumed_at'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF OLD.consumed_at IS NOT NULL THEN
                RAISE EXCEPTION 'signer_challenge % is already consumed', OLD.id
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER signer_challenge_guard BEFORE UPDATE ON signer_challenge "
        "FOR EACH ROW EXECUTE FUNCTION signer_challenge_guard()"
    )

    op.execute(
        """
        CREATE FUNCTION approver_credential_guard() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF (NEW.id, NEW.user_id, NEW.role, NEW.credential_id, NEW.public_key,
                NEW.algorithm, NEW.label, NEW.enrolled_by, NEW.created_at)
               IS DISTINCT FROM
               (OLD.id, OLD.user_id, OLD.role, OLD.credential_id, OLD.public_key,
                OLD.algorithm, OLD.label, OLD.enrolled_by, OLD.created_at) THEN
                RAISE EXCEPTION 'approver_credential keys and roles are immutable'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF OLD.revoked_at IS NOT NULL
               AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
                RAISE EXCEPTION 'approver_credential % stays revoked', OLD.id
                    USING ERRCODE = 'check_violation';
            END IF;
            IF NEW.sign_count < OLD.sign_count THEN
                RAISE EXCEPTION 'approver_credential sign_count never decreases'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER approver_credential_guard BEFORE UPDATE ON approver_credential "
        "FOR EACH ROW EXECUTE FUNCTION approver_credential_guard()"
    )

    op.execute(
        """
        CREATE FUNCTION approval_grant_guard() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF (NEW.id, NEW.change_record_id, NEW.challenge_id, NEW.credential_id,
                NEW.approver_id, NEW.action, NEW.target, NEW.parameters, NEW.dry_run_hash,
                NEW.payload, NEW.signature, NEW.key_id, NEW.nonce, NEW.issued_at,
                NEW.expires_at)
               IS DISTINCT FROM
               (OLD.id, OLD.change_record_id, OLD.challenge_id, OLD.credential_id,
                OLD.approver_id, OLD.action, OLD.target, OLD.parameters, OLD.dry_run_hash,
                OLD.payload, OLD.signature, OLD.key_id, OLD.nonce, OLD.issued_at,
                OLD.expires_at) THEN
                RAISE EXCEPTION 'approval_grant is immutable except state and outcome'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF NEW.state IS DISTINCT FROM OLD.state AND NOT (
                (OLD.state = 'issued' AND NEW.state IN ('applying', 'consumed', 'revoked', 'expired'))
                OR (OLD.state = 'applying' AND NEW.state = 'consumed')
            ) THEN
                RAISE EXCEPTION 'approval_grant cannot move from % to %', OLD.state, NEW.state
                    USING ERRCODE = 'check_violation';
            END IF;
            IF OLD.state IN ('consumed', 'revoked', 'expired')
               AND NEW.outcome IS DISTINCT FROM OLD.outcome THEN
                RAISE EXCEPTION 'approval_grant % is final', OLD.id
                    USING ERRCODE = 'check_violation';
            END IF;
            NEW.updated_at := now();
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER approval_grant_guard BEFORE UPDATE ON approval_grant "
        "FOR EACH ROW EXECUTE FUNCTION approval_grant_guard()"
    )
    op.execute(
        """
        CREATE FUNCTION approval_grant_insert_guard() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.state <> 'issued' OR NEW.outcome IS NOT NULL THEN
                RAISE EXCEPTION 'an approval_grant starts issued'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER approval_grant_insert_guard BEFORE INSERT ON approval_grant "
        "FOR EACH ROW EXECUTE FUNCTION approval_grant_insert_guard()"
    )

    bind = op.get_bind()
    grant_privileges(bind, TABLE_GRANTS)
    grant_column_privileges(bind, COLUMN_GRANTS)


def downgrade() -> None:
    bind = op.get_bind()
    revoke_column_privileges(bind, COLUMN_GRANTS)
    revoke_privileges(bind, TABLE_GRANTS)
    op.execute(
        "ALTER TABLE change_record DROP CONSTRAINT IF EXISTS change_record_claimed_by_grant_fkey"
    )
    op.execute("DROP TABLE IF EXISTS approval_grant")
    op.execute("DROP TABLE IF EXISTS approver_credential")
    op.execute("DROP TABLE IF EXISTS signer_challenge")
    op.execute("DROP TABLE IF EXISTS change_record")
    op.execute("DROP FUNCTION IF EXISTS approval_grant_insert_guard()")
    op.execute("DROP FUNCTION IF EXISTS approval_grant_guard()")
    op.execute("DROP FUNCTION IF EXISTS approver_credential_guard()")
    op.execute("DROP FUNCTION IF EXISTS signer_challenge_guard()")
    op.execute("DROP FUNCTION IF EXISTS change_record_insert_guard()")
    op.execute("DROP FUNCTION IF EXISTS change_record_guard()")
