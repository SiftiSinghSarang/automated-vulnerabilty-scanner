"""Automated tests for Endpoint Security & Device Compliance (Phase 1 Simulator)."""

from app.scanners.endpoint_simulator import (
    DEPARTMENTS,
    SIMULATED_SEED,
    TOTAL_SIMULATED_ENDPOINTS,
    _generate_synthetic_dataset,
    compute_endpoint_overview,
    evaluate_endpoint_posture,
    get_simulated_endpoints,
    query_endpoints,
)


def test_deterministic_150_endpoint_dataset_generation():
    ep1, ev1 = _generate_synthetic_dataset(seed=SIMULATED_SEED, count=TOTAL_SIMULATED_ENDPOINTS)
    ep2, ev2 = _generate_synthetic_dataset(seed=SIMULATED_SEED, count=TOTAL_SIMULATED_ENDPOINTS)

    assert len(ep1) == 150
    assert ep1 == ep2
    assert ev1 == ev2

    categories = {e["device_category"] for e in ep1}
    assert {"Desktop", "Laptop", "Workstation", "Server"}.issubset(categories)

    oses = {e["operating_system"] for e in ep1}
    assert oses == {"Windows", "macOS", "Linux"}

    depts = {e["department"] for e in ep1}
    assert set(DEPARTMENTS) == depts

    assert all(e["simulated_environment"] is True for e in ep1)
    assert len({e["endpoint_id"] for e in ep1}) == 150


def test_dynamic_endpoint_overview_calculations_and_empty_state():
    endpoints, events = get_simulated_endpoints()
    overview = compute_endpoint_overview(endpoints, events)

    assert overview["simulated_label"] == "Simulated Enterprise Environment"
    assert overview["total_endpoints"] == 150
    assert (
        overview["compliant_devices"]
        + overview["partially_compliant_devices"]
        + overview["non_compliant_devices"]
        == 150
    )
    assert sum(item["value"] for item in overview["os_distribution"]) == 150
    assert sum(item["count"] for item in overview["risk_distribution"]) == 150
    assert sum(d["device_count"] for d in overview["department_comparison"]) == 150
    assert len(overview["compliance_trend_30d"]) == 30

    expected_rate = round((overview["compliant_devices"] / 150) * 100.0, 1)
    assert overview["compliance_trend_30d"][-1]["compliant_pct"] == expected_rate
    assert 0.0 <= overview["antivirus_coverage_pct"] <= 100.0
    assert 0.0 <= overview["firewall_coverage_pct"] <= 100.0
    assert 0.0 <= overview["disk_encryption_coverage_pct"] <= 100.0
    assert 0.0 <= overview["patch_compliance_pct"] <= 100.0
    assert 0.0 <= overview["overall_security_score"] <= 100.0
    assert len(overview["recent_events"]) > 0
    assert len(overview["attention_devices"]) > 0

    # Empty dataset handling
    empty_ov = compute_endpoint_overview([], [])
    assert empty_ov["total_endpoints"] == 0
    assert empty_ov["overall_security_score"] == 0.0


def test_endpoint_filtering_sorting_and_pagination():
    # Operating system filter
    win_res = query_endpoints(os_filter="Windows", page=1, page_size=10)
    assert win_res["total"] > 0
    assert len(win_res["items"]) == 10
    assert all(e["operating_system"] == "Windows" for e in win_res["items"])

    # Department + search + category combined filter
    eng_res = query_endpoints(department="Engineering", category="Server", page=1, page_size=50)
    assert all(e["department"] == "Engineering" and e["device_category"] == "Server" for e in eng_res["items"])

    search_res = query_endpoints(search="EP-0010", page=1, page_size=10)
    assert search_res["total"] == 1
    assert search_res["items"][0]["endpoint_id"] == "EP-0010"

    # Sorting check
    asc_res = query_endpoints(sort_by="risk_score", sort_dir="asc", page=1, page_size=15)
    scores = [e["risk_score"] for e in asc_res["items"]]
    assert scores == sorted(scores)

    # Pagination boundaries & clamping
    p1 = query_endpoints(page=1, page_size=15)
    p2 = query_endpoints(page=2, page_size=15)
    assert p1["total_pages"] == 10
    assert p1["items"][0]["endpoint_id"] != p2["items"][0]["endpoint_id"]

    clamped = query_endpoints(page=999, page_size=15)
    assert clamped["page"] == 10


def test_os_specific_controls_compliance_and_missing_data_handling():
    # 1. Server with Not Applicable screen lock & USB policy (should not penalize denominator)
    linux_srv = evaluate_endpoint_posture(
        {
            "endpoint_id": "EP-TEST-1",
            "hostname": "ops-srv-test.corp.sim",
            "operating_system": "Linux",
            "os_version": "Ubuntu Server 24.04 LTS",
            "device_category": "Server",
            "assigned_employee": "Ops Team",
            "department": "IT Operations",
            "online_status": "Online",
            "last_checkin": "2026-12-28T11:00:00+00:00",
            "antivirus_status": "Protected",
            "firewall_status": "Enabled",
            "disk_encryption_status": "Encrypted",
            "patch_status": "Up to Date",
            "screen_lock_status": "Not Applicable",
            "auto_update_status": "Enabled",
            "removable_media_policy": "Not Applicable",
            "gatekeeper_status": "Not Applicable",
            "admin_privilege": "Least-Privilege Admin",
        }
    )
    assert linux_srv["applicable_checks"] == 5
    assert linux_srv["compliance_percentage"] == 100.0
    assert linux_srv["compliance_status"] == "Compliant"
    assert [c["name"] for c in linux_srv["os_controls"]] == [
        "Disk Encryption (LUKS)",
        "Host Firewall (ufw/nftables)",
        "Security Updates",
        "Administrative Access Policy",
    ]

    # 2. Missing / None / Unknown values must not crash and must flag unverified status
    unknown_mac = evaluate_endpoint_posture(
        {
            "endpoint_id": "EP-TEST-2",
            "hostname": "mkt-mac-test.corp.sim",
            "operating_system": "macOS",
            "os_version": "macOS Sequoia 15.2",
            "device_category": "Laptop",
            "assigned_employee": "Test User",
            "department": "Marketing",
            "online_status": "Offline",
            "last_checkin": "not-a-valid-date",
            "antivirus_status": None,
            "firewall_status": "",
            "disk_encryption_status": "Unknown",
            "patch_status": "Unknown",
            "screen_lock_status": "Unknown",
            "auto_update_status": "Unknown",
            "removable_media_policy": "Unknown",
            "gatekeeper_status": "Unknown",
            "admin_privilege": "Standard User",
        }
    )
    assert unknown_mac["unknown_checks"] == 7
    assert unknown_mac["compliance_percentage"] == 0.0
    assert unknown_mac["compliance_status"] == "Non-Compliant"
    assert any("Unknown" in c["status"] for c in unknown_mac["os_controls"])

    # 3. All Not Applicable controls must avoid ZeroDivisionError
    all_na = evaluate_endpoint_posture(
        {
            "endpoint_id": "EP-TEST-3",
            "hostname": "na.corp.sim",
            "operating_system": "Windows",
            "os_version": "Windows 11",
            "device_category": "Desktop",
            "assigned_employee": "Test",
            "department": "Finance",
            "online_status": "Online",
            "last_checkin": "2026-12-28T10:00:00+00:00",
            "antivirus_status": "Not Applicable",
            "firewall_status": "Not Applicable",
            "disk_encryption_status": "Not Applicable",
            "patch_status": "Not Applicable",
            "screen_lock_status": "Not Applicable",
            "auto_update_status": "Not Applicable",
            "removable_media_policy": "Not Applicable",
            "admin_privilege": "Standard User",
        }
    )
    assert all_na["applicable_checks"] == 0
    assert all_na["compliance_percentage"] == 0.0
    assert [c["name"] for c in all_na["os_controls"]] == [
        "Microsoft Defender",
        "BitLocker",
        "Windows Firewall",
        "Automatic Updates",
    ]


def test_endpoint_api_routes_profile_and_csv_export(client):
    r_ov = client.get("/api/endpoints/overview")
    assert r_ov.status_code == 200
    ov = r_ov.json()
    assert ov["total_endpoints"] == 150
    assert ov["simulated_label"] == "Simulated Enterprise Environment"

    r_list = client.get("/api/endpoints?os=macOS&page=1&page_size=10")
    assert r_list.status_code == 200
    body = r_list.json()
    assert body["total"] > 0
    assert len(body["items"]) <= 10
    first_id = body["items"][0]["endpoint_id"]

    r_prof = client.get(f"/api/endpoints/{first_id}")
    assert r_prof.status_code == 200
    prof = r_prof.json()
    assert prof["endpoint_id"] == first_id
    assert len(prof["os_controls"]) == 4
    assert len(prof["compliance_checklist"]) == 7

    r_missing = client.get("/api/endpoints/EP-9999")
    assert r_missing.status_code == 404

    r_csv = client.get("/api/endpoints/export.csv?os=macOS")
    assert r_csv.status_code == 200
    assert "text/csv" in r_csv.headers["content-type"]
    lines = r_csv.text.strip().splitlines()
    assert lines[0].startswith("endpoint_id,hostname,operating_system")
    assert len(lines) == body["total"] + 1
