import pandas as pd

from sentinelai.contracts.messages import validate_message
from sentinelai.investigation.ait_ads import raw_table_to_alert_messages


def _row(**kw):
    base = {"raw_line": 7, "ts": 1642204800.25, "ids_source": "wazuh", "rule_id": "31101", "level": 5,
            "signature": "Web server 400 error code.", "groups": "web", "location": "/var/log/apache2/access.log",
            "host_ip": "192.168.231.1", "hostname": "intranet", "src_ip": None, "dst_ip": None,
            "src_port": float("nan"), "dst_port": float("nan"), "protocol": None, "suricata_signature": None,
            "user": None, "full_log": "", "network": "fox"}
    base.update(kw)
    return base


def test_rows_become_valid_traceable_ids_alerts_without_labels():
    t = pd.DataFrame([
        _row(),
        _row(raw_line=8, ids_source="suricata", signature="ET SCAN Nmap", host_ip=None, src_ip="10.0.0.5",
             dst_ip="192.168.231.1", src_port=4444.0, dst_port=80.0, protocol="TCP"),
        _row(raw_line=9, ids_source="aminer", signature="New characters in DNS domain", host_ip=None),  # no IP: skipped
        _row(raw_line=10, host_ip="not-an-ip"),                                                          # invalid: skipped
    ])
    msgs = raw_table_to_alert_messages(t, "fox")
    assert [m["message_id"] for m in msgs] == ["alert-fox-ads-wazuh-00000007", "alert-fox-ads-suricata-00000008"]
    assert all(validate_message(m) == [] for m in msgs)
    assert msgs[0]["signature"] == "Wazuh: Web server 400 error code."
    assert msgs[1]["signature"] == "Suricata: Alert - ET SCAN Nmap" and msgs[1]["protocol"] == 6
    assert msgs[0]["evidence_refs"] == ["raw_log:fox/ads/wazuh/7"]
    assert msgs[0]["first_seen"] == "2022-01-15T00:00:00.250Z"
    assert not any("label" in k for m in msgs for k in m)
