from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from collections.abc import Iterable, Mapping
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.engine import Connection

API = "athena_api"
WORKER = "athena_worker"
SCHEDULER = "athena_scheduler"
SIGNER = "athena_signer"
EXECUTOR = "athena_executor"
EGRESS_PROXY = "athena_egress_proxy"
SANDBOX_RUNNER = "athena_sandbox_runner"
MIGRATE = "athena_migrate"
MIGRATE_PASSWORD_FILE = "migrate_db_password"  # noqa: S105
EXECUTOR_EGRESS = "athena_executor_egress"
APPLICATION_SCHEMAS = ("public", "telemetry_part")

SERVICE_ROLES: dict[str, str] = {
    "api": API,
    "worker": WORKER,
    "scheduler": SCHEDULER,
    "signer": SIGNER,
    "executor": EXECUTOR,
    "egress_proxy": EGRESS_PROXY,
    "sandbox_runner": SANDBOX_RUNNER,
    "executor_egress": EXECUTOR_EGRESS,
}

AUDIT_TABLE = "audit_event"
AUDIT_PRIVILEGES = frozenset({"SELECT", "INSERT"})
ALLOWED_PRIVILEGES = frozenset({"SELECT", "INSERT", "UPDATE", "DELETE"})

Grants = Mapping[str, Mapping[str, Iterable[str]]]

_IDENTIFIER = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
_SCRAM_ITERATIONS = 4096


def _identifier(name: str) -> str:
    if not _IDENTIFIER.match(name):
        raise ValueError(f"not a plain identifier: {name!r}")
    return f'"{name}"'


def _privileges(table: str, privileges: Iterable[str]) -> list[str]:
    wanted = sorted({p.upper() for p in privileges})
    unknown = set(wanted) - ALLOWED_PRIVILEGES
    if unknown:
        raise ValueError(f"privileges {sorted(unknown)} are never granted to a service role")
    if table == AUDIT_TABLE and not set(wanted) <= AUDIT_PRIVILEGES:
        raise ValueError("audit_event is append-only: only SELECT and INSERT may be granted")
    return wanted


def _role_exists(bind: Connection, role: str) -> bool:
    return bool(
        bind.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :role"), {"role": role}).scalar()
    )


def ensure_roles(bind: Connection, roles: Iterable[str]) -> None:
    for role in roles:
        quoted = _identifier(role)
        if not _role_exists(bind, role):
            bind.execute(text(f"CREATE ROLE {quoted} NOLOGIN"))


def _owned_sequences(bind: Connection, table: str) -> list[str]:
    return list(
        bind.execute(
            text(
                "SELECT s.relname FROM pg_class s "
                "JOIN pg_depend d ON d.objid = s.oid AND d.classid = 'pg_class'::regclass "
                "JOIN pg_class t ON t.oid = d.refobjid "
                "JOIN pg_namespace n ON n.oid = t.relnamespace "
                "WHERE s.relkind = 'S' AND d.deptype IN ('a', 'i') "
                "AND n.nspname = 'public' AND t.relname = :table "
                "ORDER BY s.relname"
            ),
            {"table": table},
        ).scalars()
    )


def grant_privileges(bind: Connection, grants: Grants) -> None:
    for role, tables in grants.items():
        quoted_role = _identifier(role)
        bind.execute(text(f"GRANT USAGE ON SCHEMA public TO {quoted_role}"))
        for table, privileges in tables.items():
            wanted = _privileges(table, privileges)
            if not wanted:
                continue
            bind.execute(
                text(f"GRANT {', '.join(wanted)} ON {_identifier(table)} TO {quoted_role}")
            )
            if "INSERT" in wanted:
                for sequence in _owned_sequences(bind, table):
                    bind.execute(
                        text(f"GRANT USAGE ON SEQUENCE {_identifier(sequence)} TO {quoted_role}")
                    )


def revoke_privileges(bind: Connection, grants: Grants) -> None:
    for role, tables in grants.items():
        quoted_role = _identifier(role)
        for table, privileges in tables.items():
            wanted = _privileges(table, privileges)
            if not wanted:
                continue
            bind.execute(
                text(f"REVOKE {', '.join(wanted)} ON {_identifier(table)} FROM {quoted_role}")
            )
            if "INSERT" in wanted:
                for sequence in _owned_sequences(bind, table):
                    bind.execute(
                        text(f"REVOKE USAGE ON SEQUENCE {_identifier(sequence)} FROM {quoted_role}")
                    )


ColumnGrants = Mapping[str, Mapping[str, Mapping[str, Iterable[str]]]]


def _column_statements(grants: ColumnGrants) -> Iterable[tuple[str, str, str]]:
    for role, tables in grants.items():
        quoted_role = _identifier(role)
        for table, privileges in tables.items():
            for privilege, columns in privileges.items():
                wanted = privilege.upper()
                if wanted not in ALLOWED_PRIVILEGES - {"DELETE"}:
                    raise ValueError(f"{wanted} cannot be granted on columns")
                if table == AUDIT_TABLE:
                    raise ValueError("audit_event privileges are never column scoped")
                listed = ", ".join(_identifier(column) for column in sorted(set(columns)))
                if not listed:
                    continue
                yield quoted_role, f"{wanted} ({listed}) ON {_identifier(table)}", table


def grant_column_privileges(bind: Connection, grants: ColumnGrants) -> None:
    for quoted_role, clause, table in _column_statements(grants):
        bind.execute(text(f"GRANT USAGE ON SCHEMA public TO {quoted_role}"))
        bind.execute(text(f"GRANT {clause} TO {quoted_role}"))
        if clause.startswith("INSERT"):
            for sequence in _owned_sequences(bind, table):
                bind.execute(
                    text(f"GRANT USAGE ON SEQUENCE {_identifier(sequence)} TO {quoted_role}")
                )


def revoke_column_privileges(bind: Connection, grants: ColumnGrants) -> None:
    for quoted_role, clause, _table in _column_statements(grants):
        bind.execute(text(f"REVOKE {clause} FROM {quoted_role}"))


def revoke_everything(bind: Connection, roles: Iterable[str]) -> None:
    for role in roles:
        if not _role_exists(bind, role):
            continue
        quoted = _identifier(role)
        bind.execute(text(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {quoted}"))
        bind.execute(text(f"REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {quoted}"))
        bind.execute(text(f"REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM {quoted}"))
        bind.execute(text(f"REVOKE ALL ON SCHEMA public FROM {quoted}"))


def scram_sha256(password: str, *, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    salted = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _SCRAM_ITERATIONS)
    client_key = hmac.digest(salted, b"Client Key", "sha256")
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.digest(salted, b"Server Key", "sha256")

    def b64(raw: bytes) -> str:
        return base64.b64encode(raw).decode("ascii")

    return f"SCRAM-SHA-256${_SCRAM_ITERATIONS}:{b64(salt)}${b64(stored_key)}:{b64(server_key)}"


_VERIFIER = re.compile(r"^SCRAM-SHA-256\$\d+:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$")


def _verifier(role: str, password: str) -> str:
    if not password:
        raise ValueError(f"empty password for {role}")
    verifier = scram_sha256(password)
    if not _VERIFIER.match(verifier):
        raise ValueError("malformed SCRAM verifier")
    return verifier


def _is_superuser(bind: Connection) -> bool:
    return bool(
        bind.execute(
            text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
        ).scalar_one()
    )


def enable_login(bind: Connection, role: str, password: str) -> None:
    verifier = _verifier(role, password)
    if _is_superuser(bind):
        bind.exec_driver_sql(
            f"ALTER ROLE {_identifier(role)} WITH LOGIN NOSUPERUSER NOCREATEDB "
            f"NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{verifier}'"
        )
        return
    bind.exec_driver_sql(f"ALTER ROLE {_identifier(role)} WITH LOGIN PASSWORD '{verifier}'")
    escalated = bind.execute(
        text(
            "SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls "
            "FROM pg_roles WHERE rolname = :role"
        ),
        {"role": role},
    ).scalar_one()
    if escalated:
        raise ValueError(
            f"{role} holds a privileged attribute that only a superuser can remove; "
            "run `athena db-bootstrap`"
        )


def _owned_objects(bind: Connection) -> list[str]:
    relations = bind.execute(
        text(
            "SELECT c.relkind, format('%I.%I', n.nspname, c.relname) AS name FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = ANY(:schemas) AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f') "
            "AND pg_get_userbyid(c.relowner) <> :owner "
            "AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass "
            "AND d.objid = c.oid AND d.refobjid <> c.oid AND d.deptype IN ('a', 'i', 'e')) "
            "ORDER BY n.nspname, c.relname"
        ),
        {"owner": MIGRATE, "schemas": list(APPLICATION_SCHEMAS)},
    ).all()
    kinds = {"r": "TABLE", "p": "TABLE", "v": "VIEW", "m": "MATERIALIZED VIEW"}
    kinds |= {"S": "SEQUENCE", "f": "FOREIGN TABLE"}
    statements = [f"ALTER {kinds[row.relkind]} {row.name}" for row in relations]
    routines = bind.execute(
        text(
            "SELECT p.oid::regprocedure::text AS signature FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = ANY(:schemas) AND pg_get_userbyid(p.proowner) <> :owner "
            "AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass "
            "AND d.objid = p.oid AND d.deptype = 'e') ORDER BY 1"
        ),
        {"owner": MIGRATE, "schemas": list(APPLICATION_SCHEMAS)},
    ).scalars()
    statements.extend(f"ALTER ROUTINE {signature}" for signature in routines)
    types = bind.execute(
        text(
            "SELECT format('%I.%I', n.nspname, t.typname) FROM pg_type t "
            "JOIN pg_namespace n ON n.oid = t.typnamespace "
            "WHERE n.nspname = ANY(:schemas) AND t.typtype IN ('e', 'd', 'r', 'm') "
            "AND pg_get_userbyid(t.typowner) <> :owner "
            "AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_type'::regclass "
            "AND d.objid = t.oid AND d.deptype = 'e') ORDER BY 1"
        ),
        {"owner": MIGRATE, "schemas": list(APPLICATION_SCHEMAS)},
    ).scalars()
    statements.extend(f"ALTER TYPE {name}" for name in types)
    return statements


def bootstrap_migrate_role(bind: Connection, password: str) -> dict[str, object]:
    if not _is_superuser(bind):
        raise PermissionError("db-bootstrap must connect as the Postgres bootstrap superuser")
    verifier = _verifier(MIGRATE, password)
    quoted = _identifier(MIGRATE)
    attributes = (
        "LOGIN NOSUPERUSER CREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS NOINHERIT "
        f"PASSWORD '{verifier}'"
    )
    created = not _role_exists(bind, MIGRATE)
    verb = "CREATE" if created else "ALTER"
    bind.exec_driver_sql(f"{verb} ROLE {quoted} WITH {attributes}")
    database = bind.execute(text("SELECT current_database()")).scalar_one()
    bind.exec_driver_sql(
        f"GRANT CONNECT, CREATE, TEMPORARY ON DATABASE {_quote_any(database)} TO {quoted}"
    )
    schemas = bind.execute(
        text(
            "SELECT quote_ident(nspname) FROM pg_namespace WHERE nspname = ANY(:schemas) "
            "AND pg_get_userbyid(nspowner) <> :owner ORDER BY 1"
        ),
        {"owner": MIGRATE, "schemas": list(APPLICATION_SCHEMAS)},
    ).scalars()
    for schema in schemas:
        bind.exec_driver_sql(f"ALTER SCHEMA {schema} OWNER TO {quoted}")
    transferred = _owned_objects(bind)
    for statement in transferred:
        bind.exec_driver_sql(f"{statement} OWNER TO {quoted}")
    administered = []
    for role in SERVICE_ROLES.values():
        if _role_exists(bind, role):
            bind.exec_driver_sql(
                f"GRANT {_identifier(role)} TO {quoted} WITH ADMIN OPTION, INHERIT FALSE, SET FALSE"
            )
            administered.append(role)
    return {
        "role": MIGRATE,
        "created": created,
        "transferred": len(transferred),
        "administers": sorted(administered),
    }


def _quote_any(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def migration_owner_status(bind: Connection) -> dict[str, object]:
    rows = bind.execute(
        text(
            "SELECT DISTINCT r.rolname, r.rolsuper FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "JOIN pg_roles r ON r.oid = c.relowner "
            "WHERE n.nspname = ANY(:schemas) AND c.relkind IN ('r', 'p') ORDER BY r.rolname"
        ),
        {"schemas": list(APPLICATION_SCHEMAS)},
    ).all()
    return {
        "owners": [row.rolname for row in rows],
        "superuser_owners": [row.rolname for row in rows if row.rolsuper],
    }


def role_password_files(directory: str | Path) -> dict[str, Path]:
    base = Path(directory)
    return {
        role: base / f"{service}_db_password"
        for service, role in SERVICE_ROLES.items()
        if (base / f"{service}_db_password").is_file()
    }


def provision_logins(bind: Connection, directory: str | Path) -> dict[str, list[str]]:
    files = role_password_files(directory)
    enabled: list[str] = []
    for role, path in files.items():
        password = path.read_text(encoding="utf-8").strip()
        if not password:
            continue
        enable_login(bind, role, password)
        enabled.append(role)
    missing = sorted(set(SERVICE_ROLES.values()) - set(enabled))
    return {"enabled": sorted(enabled), "skipped": missing}


def role_status(bind: Connection) -> dict[str, object]:
    current = bind.execute(
        text(
            "SELECT current_user, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user"
        )
    ).one()
    present = {
        row.rolname: bool(row.rolcanlogin)
        for row in bind.execute(
            text("SELECT rolname, rolcanlogin FROM pg_roles WHERE rolname = ANY(:roles)"),
            {"roles": list(SERVICE_ROLES.values())},
        )
    }
    return {
        "user": current[0],
        "privileged": bool(current[1] or current[2]),
        "missing": sorted(set(SERVICE_ROLES.values()) - set(present)),
        "login": sorted(role for role, can in present.items() if can),
    }
