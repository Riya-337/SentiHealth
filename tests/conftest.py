import sys
import os

_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

for sub in ["core", "ml", "security", "api", "privacy", "deception", "retraining"]:
    sub_path = os.path.join(_PROJECT_ROOT, sub)
    if os.path.exists(sub_path) and sub_path not in sys.path:
        sys.path.insert(0, sub_path)


import pytest


@pytest.fixture(autouse=True)
def _keep_alert_logs_out_of_the_real_logs(tmp_path, monkeypatch):
    """Chain-tamper tests raise alerts on purpose; send them to a temp file, not logs/."""
    import self_healing_responder as shr
    monkeypatch.setattr(shr, "INTEGRITY_ALERTS", str(tmp_path / "integrity_alerts.log"))
    monkeypatch.setattr(shr, "TAMPER_ALERTS", str(tmp_path / "tamper_alerts.log"))
    for name in ("dashboard", "scripts.restore_audit_chain", "restore_audit_chain"):
        mod = sys.modules.get(name)
        if mod is not None and hasattr(mod, "TAMPER_ALERTS"):
            monkeypatch.setattr(mod, "TAMPER_ALERTS", str(tmp_path / "tamper_alerts.log"))
