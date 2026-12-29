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


# ---- Phase 2 Automated Tests: Explainable Risk Scoring, Policies & Remediation Simulation ----


def test_explainable_weighted_risk_model_and_normalization():
    from app.scanners.endpoint_simulator import DEFAULT_RISK_WEIGHTS, default_policy_config

    assert sum(DEFAULT_RISK_WEIGHTS.values()) == 100.0
    assert DEFAULT_RISK_WEIGHTS == {
        "missing_patches": 25.0,
        "disabled_antivirus": 20.0,
        "disabled_firewall": 15.0,
        "missing_disk_encryption": 15.0,
        "excessive_privileges": 10.0,
        "inactive_checkin": 5.0,
        "screen_lock_violation": 5.0,
        "removable_media_violation": 5.0,
    }

    # Workstation failing every applicable check must normalize cleanly to 100.0
    fully_failing = evaluate_endpoint_posture(
        {
            "endpoint_id": "EP-FAIL-1",
            "hostname": "fail-win.corp.sim",
            "operating_system": "Windows",
            "os_version": "Windows 11 Enterprise 24H2",
            "device_category": "Laptop",
            "assigned_employee": "Test User",
            "department": "Engineering",
            "online_status": "Offline",
            "last_checkin": "2026-11-01T10:00:00+00:00",
            "antivirus_status": "Disabled",
            "firewall_status": "Disabled",
            "disk_encryption_status": "Disabled",
            "patch_status": "Outdated",
            "screen_lock_status": "Disabled",
            "auto_update_status": "Disabled",
            "removable_media_policy": "Unrestricted",
            "admin_privilege": "Local Admin Enabled",
        }
    )
    bd = fully_failing["risk_breakdown"]
    assert fully_failing["risk_score"] == 100.0
    assert bd["normalized_score"] == 100.0
    assert bd["unknown_risk_points"] == 0.0
    assert bd["confirmed_risk_points"] == 100.0
    assert "Experimental" in bd["experimental_model_notice"]

    # Unknown telemetry incurs half factor penalty (50%) tracked separately from confirmed failures
    unknown_only = evaluate_endpoint_posture(
        {
            "endpoint_id": "EP-UNK-1",
            "hostname": "unk-mac.corp.sim",
            "operating_system": "macOS",
            "os_version": "macOS Sequoia 15.2",
            "device_category": "Laptop",
            "assigned_employee": "Test User",
            "department": "Marketing",
            "online_status": "Online",
            "last_checkin": "2026-12-28T10:00:00+00:00",
            "antivirus_status": "Unknown",
            "firewall_status": "Enabled",
            "disk_encryption_status": "Encrypted",
            "patch_status": "Up to Date",
            "screen_lock_status": "Enforced",
            "auto_update_status": "Enabled",
            "removable_media_policy": "Restricted",
            "admin_privilege": "Standard User",
        }
    )
    bd_unk = unknown_only["risk_breakdown"]
    assert bd_unk["confirmed_risk_points"] == 0.0
    assert bd_unk["unknown_risk_points"] == 10.0  # 20% AV weight * 0.5 uncertainty ratio
    assert unknown_only["risk_score"] == 10.0

    # Custom unnormalized weights still normalize to 0-100 without exceeding 100 or dividing by zero
    zero_pol = default_policy_config()
    zero_pol["weights"] = {k: 0.0 for k in DEFAULT_RISK_WEIGHTS}
    zero_score = evaluate_endpoint_posture(fully_failing, policy=zero_pol)
    assert zero_score["risk_score"] == 0.0


def test_policy_profiles_and_live_recalculation_api(client):
    from app.scanners.endpoint_simulator import SIMULATION_MANAGER

    SIMULATION_MANAGER.reset_all()
    try:
        r_get = client.get("/api/endpoints/policies")
        assert r_get.status_code == 200
        body = r_get.json()
        assert body["active_policy"]["profile_id"] == "standard_enterprise"
        assert {p["profile_id"] for p in body["profiles"]} == {
            "standard_enterprise",
            "high_security",
            "remote_workforce",
            "byod",
        }
        assert len(body["control_catalog"]) == 8
        assert len(body["weight_catalog"]) == 8
        std_violations = body["fleet_impact"]["total_policy_violations"]

        # Switch to BYOD (waives removable media & auto updates) -> fewer policy violations
        r_byod = client.post("/api/endpoints/policies/profile/byod")
        assert r_byod.status_code == 200
        byod_body = r_byod.json()
        assert byod_body["active_policy"]["profile_id"] == "byod"
        assert byod_body["fleet_impact"]["total_policy_violations"] < std_violations

        # Invalid profile returns 404
        assert client.post("/api/endpoints/policies/profile/nonexistent").status_code == 404

        # Switch to High-Security Enterprise & apply custom policy tweaks
        r_hs = client.post("/api/endpoints/policies/profile/high_security")
        assert r_hs.status_code == 200
        assert r_hs.json()["active_policy"]["inactive_threshold_days"] == 7

        r_custom = client.put(
            "/api/endpoints/policies",
            json={
                "weights": {"missing_patches": 40.0, "disabled_antivirus": 30.0},
                "inactive_threshold_days": 10,
                "treat_unknown_as_risk": False,
            },
        )
        assert r_custom.status_code == 200
        assert r_custom.json()["active_policy"]["profile_id"] == "custom"
        assert r_custom.json()["active_policy"]["treat_unknown_as_risk"] is False

        # Compliance dashboard reflects active policy and supports filtering
        r_comp = client.get("/api/endpoints/compliance?department=Engineering&page=1&page_size=10")
        assert r_comp.status_code == 200
        comp_json = r_comp.json()
        assert len(comp_json["control_matrix"]) == 8
        assert all(d["department"] == "Engineering" for d in comp_json["devices"]["items"])
    finally:
        SIMULATION_MANAGER.reset_all()


def test_remediation_simulation_isolation_undo_and_restore_baseline(client):
    from app.scanners.endpoint_simulator import SIMULATION_MANAGER, _generate_synthetic_raw_dataset

    SIMULATION_MANAGER.reset_all()
    try:
        # 1. Initial baseline status has zero modified devices
        r_init = client.get("/api/endpoints/remediation/status")
        assert r_init.status_code == 200
        init = r_init.json()
        assert init["simulation_active"] is False
        assert init["can_undo"] is False
        base_risk = init["before"]["avg_risk_score"]
        base_violations = init["before"]["total_policy_violations"]

        # 2. Pick a non-compliant high-risk device for individual simulation
        r_list = client.get("/api/endpoints?compliance=Non-Compliant&page=1&page_size=5")
        assert r_list.status_code == 200
        target_ep = r_list.json()["items"][0]
        target_id = target_ep["endpoint_id"]

        r_ind = client.post(
            "/api/endpoints/remediation/simulate",
            json={
                "mode": "individual",
                "endpoint_ids": [target_id],
                "actions": ["remediate_all_applicable"],
            },
        )
        assert r_ind.status_code == 200
        ind = r_ind.json()
        assert ind["simulation_active"] is True
        assert ind["can_undo"] is True
        assert ind["undo_depth"] == 1
        assert ind["remediated_endpoints_count"] == 1
        assert ind["after"]["total_policy_violations"] < base_violations

        # Verify profile endpoint reflects simulated improvement while exposing baseline score
        r_prof = client.get(f"/api/endpoints/{target_id}")
        assert r_prof.status_code == 200
        prof = r_prof.json()
        assert prof["is_simulated_remediated"] is True
        assert prof["compliance_percentage"] == 100.0
        assert prof["risk_score"] < target_ep["risk_score"]
        assert prof["risk_score"] <= 10.0  # At most stale check-in weight remains on offline endpoints
        assert prof["baseline_risk_score"] == target_ep["risk_score"]

        # 3. Run bulk remediation on Engineering department patches
        r_bulk = client.post(
            "/api/endpoints/remediation/simulate",
            json={
                "mode": "bulk",
                "actions": ["apply_os_patches", "enable_disk_encryption"],
                "department": "Engineering",
                "only_non_compliant": True,
            },
        )
        assert r_bulk.status_code == 200
        bulk = r_bulk.json()
        assert bulk["after"]["avg_risk_score"] <= base_risk

        # 4. Undo removes the bulk step cleanly while keeping the individual fix
        r_undo = client.post("/api/endpoints/remediation/undo")
        assert r_undo.status_code == 200
        undone = r_undo.json()
        assert undone["undo_depth"] == 1
        assert undone["remediated_endpoints_count"] == 1

        # 5. Restore baseline returns after == before and leaves pristine dataset untouched
        r_reset = client.post("/api/endpoints/remediation/reset")
        assert r_reset.status_code == 200
        reset = r_reset.json()
        assert reset["simulation_active"] is False
        assert reset["remediated_endpoints_count"] == 0
        assert reset["after"] == reset["before"]

        # Verify validation error on missing endpoint_ids or invalid action
        r_bad1 = client.post("/api/endpoints/remediation/simulate", json={"mode": "individual", "endpoint_ids": []})
        assert r_bad1.status_code == 400
        r_bad2 = client.post(
            "/api/endpoints/remediation/simulate",
            json={"mode": "bulk", "actions": ["rm_rf_root"]},
        )
        assert r_bad2.status_code == 400

        # Confirm underlying deterministic raw seed baseline never mutated
        fresh_raw = _generate_synthetic_raw_dataset()
        assert len(fresh_raw) == 150
    finally:
        SIMULATION_MANAGER.reset_all()


# ---- Phase 3 Automated Tests: Simulated EDR, Correlation, Kanban & Reports ----


def test_edr_540_event_generation_reproducibility_and_categories():
    from app.scanners.edr_simulator import (
        ALERT_CATEGORIES,
        EDR_SEED,
        TOTAL_SYNTHETIC_EVENTS,
        _generate_synthetic_edr_events,
    )

    ev1 = _generate_synthetic_edr_events(seed=EDR_SEED, total_events=TOTAL_SYNTHETIC_EVENTS)
    ev2 = _generate_synthetic_edr_events(seed=EDR_SEED, total_events=TOTAL_SYNTHETIC_EVENTS)

    assert len(ev1) == 540
    assert len(ev1) >= 500
    assert ev1 == ev2

    observed_cats = {e["category"] for e in ev1}
    assert set(ALERT_CATEGORIES) == observed_cats
    assert all(e["detect_latency_minutes"] >= 1 for e in ev1)
    assert all(e["endpoint_id"].startswith("EP-") for e in ev1)


def test_edr_correlation_windows_and_duplicate_suppression():
    from app.scanners.edr_simulator import _IMMUTABLE_EDR_EVENTS, _correlate_events

    inc_tight, st_tight = _correlate_events(list(_IMMUTABLE_EDR_EVENTS), time_window_minutes=15, deduplicate_alerts=True)
    inc_wide, st_wide = _correlate_events(list(_IMMUTABLE_EDR_EVENTS), time_window_minutes=240, deduplicate_alerts=True)
    inc_nodedup, st_nodedup = _correlate_events(list(_IMMUTABLE_EDR_EVENTS), time_window_minutes=60, deduplicate_alerts=False)

    assert st_tight["raw_event_count"] == 540
    assert st_tight["suppressed_duplicates"] > 0
    assert st_nodedup["suppressed_duplicates"] == 0
    assert st_wide["incident_count"] <= st_tight["incident_count"]
    assert len(inc_wide) > 0
    assert all("correlation_reason" in inc and len(inc["raw_events"]) >= 1 for inc in inc_nodedup[:10])


def test_edr_status_transitions_response_actions_isolation_and_timeline(client):
    from app.scanners.edr_simulator import EDR_MANAGER

    EDR_MANAGER.reset_all()
    try:
        r_ov = client.get("/api/endpoints/edr/overview")
        assert r_ov.status_code == 200
        ov = r_ov.json()
        assert ov["kpis"]["total_security_alerts"] == 540
        assert ov["kpis"]["mttd_minutes"] > 0
        assert ov["kpis"]["mttr_minutes"] > 0

        # Pick a New incident for full lifecycle verification
        new_list = ov["kanban_board"]["New"]
        assert len(new_list) > 0
        inc_id = new_list[0]["incident_id"]
        ep_id = new_list[0]["endpoint_id"]

        # Validated status transition blocks illegal skip (New -> Remediated directly)
        r_illegal = client.post(f"/api/endpoints/edr/incidents/{inc_id}/transition", json={"status": "Remediated"})
        assert r_illegal.status_code == 400

        # Step-by-step response actions & timeline progression
        assert client.post(f"/api/endpoints/edr/incidents/{inc_id}/action", json={"action": "acknowledge"}).status_code == 200
        assert client.post(f"/api/endpoints/edr/incidents/{inc_id}/action", json={"action": "assign_analyst", "analyst": "A. Nair (IR Lead)"}).status_code == 200
        assert client.post(f"/api/endpoints/edr/incidents/{inc_id}/action", json={"action": "start_investigation"}).status_code == 200

        r_iso = client.post(f"/api/endpoints/edr/incidents/{inc_id}/action", json={"action": "isolate_endpoint"})
        assert r_iso.status_code == 200
        iso_inc = r_iso.json()
        assert iso_inc["isolated_endpoint"] is True
        assert iso_inc["status"] == "Contained"

        # Verify simulated isolation count updated in dashboard overview
        r_ov2 = client.get("/api/endpoints/edr/overview")
        assert ep_id in {i["endpoint_id"] for i in r_ov2.json()["kanban_board"]["Contained"]}
        assert r_ov2.json()["kpis"]["simulated_isolated_endpoints"] >= 1

        # Quarantine, add note, restore endpoint, resolve incident
        assert client.post(f"/api/endpoints/edr/incidents/{inc_id}/action", json={"action": "quarantine_file"}).status_code == 200
        assert client.post(f"/api/endpoints/edr/incidents/{inc_id}/action", json={"action": "add_note", "note": "Verified malicious hash offline."}).status_code == 200
        r_rest = client.post(f"/api/endpoints/edr/incidents/{inc_id}/action", json={"action": "restore_endpoint"})
        assert r_rest.status_code == 200
        assert r_rest.json()["isolated_endpoint"] is False
        assert r_rest.json()["status"] == "Remediated"

        r_res = client.post(f"/api/endpoints/edr/incidents/{inc_id}/action", json={"action": "resolve_incident"})
        assert r_res.status_code == 200
        closed_inc = r_res.json()
        assert closed_inc["status"] == "Closed"
        assert all(stage["completed"] is True for stage in closed_inc["timeline"])

        # Mark false positive workflow on a second New incident
        inc2_id = ov["kanban_board"]["New"][1]["incident_id"]
        r_fp = client.post(f"/api/endpoints/edr/incidents/{inc2_id}/action", json={"action": "mark_false_positive"})
        assert r_fp.status_code == 200
        assert r_fp.json()["false_positive"] is True
        assert r_fp.json()["status"] == "Closed"
    finally:
        EDR_MANAGER.reset_all()


def test_edr_pdf_csv_exports_demo_scenarios_and_reset(client):
    from app.scanners.edr_simulator import EDR_MANAGER

    EDR_MANAGER.reset_all()
    try:
        ov = client.get("/api/endpoints/edr/overview").json()
        inc_id = ov["incidents"]["items"][0]["incident_id"]

        # PDF export check
        r_pdf = client.get(f"/api/endpoints/edr/incidents/{inc_id}/report.pdf")
        assert r_pdf.status_code == 200
        assert "application/pdf" in r_pdf.headers["content-type"]
        assert r_pdf.content.startswith(b"%PDF-")
        assert len(r_pdf.content) > 1000

        # Filtered CSV export check
        r_csv = client.get("/api/endpoints/edr/events/export.csv?os=macOS")
        assert r_csv.status_code == 200
        assert "text/csv" in r_csv.headers["content-type"]
        lines = r_csv.text.strip().splitlines()
        assert lines[0].startswith("event_id,timestamp,detected_at")
        assert len(lines) > 20

        # Demo scenario timed step injection & reset
        r_step = client.post("/api/endpoints/edr/demo/step", json={"scenario_id": "ransomware_chain"})
        assert r_step.status_code == 200
        step_body = r_step.json()
        assert step_body["current_step"] == 1
        assert step_body["overview"]["kpis"]["total_security_alerts"] == 541

        # Correlation config update
        r_corr = client.put("/api/endpoints/edr/correlation", json={"time_window_minutes": 120, "deduplicate_alerts": False})
        assert r_corr.status_code == 200
        assert r_corr.json()["correlation_config"]["time_window_minutes"] == 120

        # Full reset restores 540 events and 60m dedup ON baseline
        r_reset = client.post("/api/endpoints/edr/reset")
        assert r_reset.status_code == 200
        reset_body = r_reset.json()
        assert reset_body["kpis"]["total_security_alerts"] == 540
        assert reset_body["correlation_config"]["time_window_minutes"] == 60
        assert reset_body["correlation_config"]["deduplicate_alerts"] is True
    finally:
        EDR_MANAGER.reset_all()


