#!/usr/bin/env python3
"""relay 最终配置与无副作用部署门禁测试，仅 CI 执行。"""

import importlib.util
from pathlib import Path
import re
from types import SimpleNamespace
import unittest
from unittest.mock import patch


root = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("adms_ci", Path(__file__).with_name("ci.py"))
ci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci)


class RelayContractTests(unittest.TestCase):
    def test_actor_survives_executor_outbox_and_relay(self):
        client = (root / "RDaemon/src/plugin/snmp_executor.rs").read_text(encoding="utf-8")
        authority = (root / "Plugins/snmpWatcher/src/authority.rs").read_text(encoding="utf-8")
        relay = (root / "Plugins/snmpWatcher/src/audit_relay.rs").read_text(encoding="utf-8")
        sql = (root / "Plugins/snmpWatcher/scripts/sql/api.postgres.sql").read_text(encoding="utf-8")
        view = (root / "scripts/sql/20261106_audit_actor_display.postgres.sql").read_text(encoding="utf-8")
        self.assertIn('"actorId": actor_id', client)
        self.assertIn("set_config('adms.actor_id',$1,TRUE)", authority)
        self.assertIn("set_config('adms.actor_id',$1,TRUE)", relay)
        self.assertIn("'actorType'", sql)
        self.assertIn("event.detail->>'actorType'='system' THEN 'System'", view)

    def test_cluster_role_and_single_password_source(self):
        library = (root / ".gitlab/scripts/lib.sh").read_text(encoding="utf-8")
        reset = (root / ".gitlab/scripts/reset-development.sh").read_text(encoding="utf-8")
        relay = (root / "Plugins/snmpWatcher/src/audit_relay.rs").read_text(encoding="utf-8")
        role = re.search(r'ADMS_SNMP_RELAY_DATABASE_USER="([^"]+)"', library).group(1)
        self.assertIn(f'const RELAY_ROLE: &str = "{role}";', relay)
        self.assertEqual(reset.count('"RELAY_USER=$ADMS_SNMP_RELAY_DATABASE_USER"'), 2)
        self.assertEqual(reset.count('$(ensure_relay_password_file)'), 2)
        unit = (root / ".gitlab/systemd/adms-snmp-audit-relay.service.template").read_text(encoding="utf-8")
        paths = re.findall(r'^Environment=ADMS_SNMP_RELAY_\w+_PASSWORD_FILE=(.+)$', unit, re.MULTILINE)
        self.assertEqual(len(paths), 2)
        self.assertEqual(paths[0], paths[1])
        name = re.search(r'ADMS_RELAY_PASSWORD_NAME="([^"]+)"', library).group(1)
        self.assertTrue(paths[0].endswith('/' + name))
        self.assertIn('chown "$ADMS_SNMP_RELAY_USER:$ADMS_SNMP_RELAY_USER"', library)

    def invoke_smoke(self, *, uid=10, exitcode=0, config=None):
        unit = (root / ".gitlab/systemd/adms-snmp-audit-relay.service.template").read_text(encoding="utf-8")
        unit = unit.replace("__DEPLOY_ROOT__", "/opt/test") if config is None else config
        with patch.object(ci.os, "geteuid", return_value=uid), \
                patch("pwd.getpwnam", return_value=SimpleNamespace(pw_uid=10)), \
                patch.object(ci.Path, "read_text", return_value=unit), \
                patch.object(ci.subprocess, "run", return_value=SimpleNamespace(returncode=exitcode)) as child, \
                patch.object(ci, "summary"):
            ci.smoke_snmp_relay()
            self.assertEqual(child.call_args.args[0], ["/opt/test/current/Plugins/snmpWatcher/bin/snmp-audit-relay", "--check"])
            self.assertEqual(child.call_args.kwargs["timeout"], 20)

    def test_probe_uses_runtime_config_and_check_only(self):
        self.invoke_smoke()

    def test_probe_rejects_wrong_identity_missing_config_and_failure(self):
        for settings in ({"uid": 11}, {"config": ""}, {"exitcode": 1}):
            with self.subTest(settings=settings), self.assertRaises(ci.CiError):
                self.invoke_smoke(**settings)


if __name__ == "__main__":
    unittest.main()
