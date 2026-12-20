from __future__ import annotations

import configparser
import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parents[2]
NODE_DEPLOY = REPO / "deploy/node"


def _unit(path: pathlib.Path) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(strict=False)
    parser.optionxform = str
    parser.read_string(path.read_text())
    return parser


def test_the_auth_journal_drop_in_grants_only_the_journal_reader_group():
    drop_in = _unit(NODE_DEPLOY / "athena-node.service.d/auth-journal.conf")
    assert drop_in.sections() == ["Service"]
    assert dict(drop_in["Service"]) == {"SupplementaryGroups": "systemd-journal"}

    source = (REPO / "node/internal/collect/auth.go").read_text()
    groups = re.search(r"journalReaderGroups = \[\]string\{([^}]*)\}", source).group(1)
    assert '"systemd-journal"' in groups


def test_the_base_unit_stays_read_only_and_out_of_home():
    service = _unit(NODE_DEPLOY / "athena-node.service")["Service"]
    assert service["ProtectSystem"] == "strict"
    assert service["ProtectHome"] == "true"
    assert service["CapabilityBoundingSet"] == ""
    assert "SupplementaryGroups" not in service


def test_the_installer_offers_the_journal_opt_in_without_enabling_it_by_default():
    script = (NODE_DEPLOY / "install-node.sh").read_text()
    assert "--auth-journal) AUTH_JOURNAL=on" in script
    assert 'AUTH_JOURNAL=""' in script
