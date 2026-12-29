import assert from 'node:assert/strict';
import { beforeEach, describe, it } from 'node:test';
import {
  EXPERIMENTAL_MODEL_NOTICE,
  POLICY_PROFILES,
  SIMULATED_LABEL,
  browserEndpointSim,
} from '../endpointBrowserSim.ts';

describe('VulnScope v3.0 Client-Side Endpoint & EDR Simulator', () => {
  beforeEach(() => {
    browserEndpointSim.resetAll();
  });

  it('generates 150 deterministic synthetic endpoints across all OSes and departments', () => {
    const ov = browserEndpointSim.getOverview();
    assert.equal(ov.simulated_label, SIMULATED_LABEL);
    assert.equal(ov.total_endpoints, 150);
    assert.equal(ov.compliant_devices + ov.partially_compliant_devices + ov.non_compliant_devices, 150);
    assert.equal(ov.department_comparison.length, 6);
    assert.equal(ov.compliance_trend_30d.length, 30);
    assert.ok(ov.overall_security_score >= 0 && ov.overall_security_score <= 100);
  });

  it('supports inventory filtering, sorting, pagination, and Unknown/Not Applicable risk attribution', () => {
    const winRes = browserEndpointSim.listEndpoints({ os: 'Windows', page: 1, page_size: 10 });
    assert.ok(winRes.total > 0);
    assert.equal(winRes.items.length, 10);
    assert.ok(winRes.items.every((e) => e.operating_system === 'Windows'));

    const single = browserEndpointSim.getEndpointProfile('EP-0010');
    assert.equal(single.endpoint_id, 'EP-0010');
    assert.ok(single.risk_breakdown);
    assert.equal(single.risk_breakdown?.experimental_model_notice, EXPERIMENTAL_MODEL_NOTICE);
    assert.ok(single.risk_score >= 0 && single.risk_score <= 100);
  });

  it('evaluates all 4 policy profiles and supports isolated remediation simulation with undo & reset', () => {
    assert.equal(POLICY_PROFILES.length, 4);
    const std = browserEndpointSim.getPolicies();
    const byod = browserEndpointSim.applyProfile('byod');
    assert.equal(byod.active_policy.profile_id, 'byod');
    assert.ok(byod.fleet_impact.total_policy_violations < std.fleet_impact.total_policy_violations);

    browserEndpointSim.applyProfile('standard_enterprise');
    const compBefore = browserEndpointSim.getRemediationComparison();
    assert.equal(compBefore.simulation_active, false);

    const simAfter = browserEndpointSim.simulateRemediation({
      mode: 'bulk',
      actions: ['remediate_all_applicable'],
      department: 'Engineering',
      only_non_compliant: true,
    });
    assert.equal(simAfter.simulation_active, true);
    assert.equal(simAfter.can_undo, true);
    assert.ok(simAfter.after.avg_risk_score < simAfter.before.avg_risk_score);
    assert.ok(simAfter.after.total_policy_violations < simAfter.before.total_policy_violations);

    const undone = browserEndpointSim.undoRemediation();
    assert.equal(undone.can_undo, false);
    assert.equal(undone.after.avg_risk_score, undone.before.avg_risk_score);

    const csv = browserEndpointSim.buildEndpointsCsv();
    assert.ok(csv.startsWith('endpoint_id,hostname,operating_system'));
    assert.equal(csv.trim().split('\n').length, 151);
  });

  it('generates 540 EDR alerts, correlates incidents with dedup, enforces Kanban transitions & demo playback', () => {
    const edrInit = browserEndpointSim.getEdrOverview({});
    assert.equal(edrInit.kpis.total_security_alerts, 540);
    assert.ok(edrInit.correlation_config.suppressed_duplicates > 0);
    assert.ok(edrInit.charts.severity_distribution.length === 4);

    // Disable dedup -> suppressed drops to 0
    const noDedup = browserEndpointSim.updateCorrelation({ time_window_minutes: 15, deduplicate_alerts: false });
    assert.equal(noDedup.correlation_config.suppressed_duplicates, 0);
    browserEndpointSim.updateCorrelation({ time_window_minutes: 60, deduplicate_alerts: true });

    // Validated Kanban transitions
    const newInc = edrInit.kanban_board.New[0];
    assert.throws(() => browserEndpointSim.transitionIncident(newInc.incident_id, 'Remediated'), /Invalid transition/);
    const iso = browserEndpointSim.performAction(newInc.incident_id, { action: 'isolate_endpoint' });
    assert.equal(iso.isolated_endpoint, true);
    assert.equal(iso.status, 'Contained');
    const restored = browserEndpointSim.performAction(newInc.incident_id, { action: 'restore_endpoint' });
    assert.equal(restored.isolated_endpoint, false);
    assert.equal(restored.status, 'Remediated');

    // Demo step injection & reset
    const step1 = browserEndpointSim.stepDemo('ransomware_chain');
    assert.equal(step1.current_step, 1);
    assert.equal(step1.overview.kpis.total_security_alerts, 541);

    browserEndpointSim.resetAll();
    assert.equal(browserEndpointSim.getEdrOverview({}).kpis.total_security_alerts, 540);
  });
});
