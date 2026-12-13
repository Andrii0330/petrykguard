from app.mitre import MitreCatalog


def test_mitre_catalog_resolves_known_techniques():
    catalog = MitreCatalog.load_default()
    t1110 = catalog.get_technique("T1110")
    assert t1110 is not None
    assert t1110["name"] == "Brute Force"
    assert "credential-access" in t1110["tactics"]

    t1059_001 = catalog.get_technique("T1059.001")
    assert t1059_001 is not None
    assert "PowerShell" in t1059_001["name"]
    assert t1059_001["url"] == "https://attack.mitre.org/techniques/T1059/001/"


def test_mitre_catalog_rejects_unknown_technique():
    catalog = MitreCatalog.load_default()
    assert catalog.get_technique("T9999") is None


def test_mitre_tactic_order_follows_kill_chain():
    catalog = MitreCatalog.load_default()
    assert catalog.tactic_order("initial-access") < catalog.tactic_order("execution")
    assert catalog.tactic_order("execution") < catalog.tactic_order("privilege-escalation")
    assert catalog.tactic_order("privilege-escalation") < catalog.tactic_order("lateral-movement")
