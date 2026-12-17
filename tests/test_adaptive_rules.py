"""Adaptive rule thresholds: bounds, step limits, never learning from flagged flows, poisoning
resistance, drift guard, analyst feedback, reset, and the versioned change log."""
import pytest

from sentinelai.detection.adaptive import (DEFAULT_BOUNDS, WIDE_BOUNDS, AdaptivePolicy, AdaptiveRuleThresholds,
                                           ThresholdStore)

WIDE = AdaptivePolicy(bounds=WIDE_BOUNDS)        # floors below the tuned values, to test falling

DEFAULTS = {"R-MANY-PORTS-5MIN": 10, "R-DNS-VOLUME-HIGH": 1000, "R-DNS-LARGE-QUERY": 450}
HOUR = 3600.0


def values(ports=2, dns_count=4, dns_avg=150.0):
    return {"win5_distinct_dst_ports": ports, "win5_dns_count": dns_count, "win5_dns_avg_bytes": dns_avg}


@pytest.fixture
def store(tmp_path):
    return ThresholdStore(tmp_path / "rules.db")


def learner(store, policy=None, lookup=None):
    return AdaptiveRuleThresholds("net", DEFAULTS, store, policy or AdaptivePolicy(), alert_lookup=lookup)


def feed_window(l, start, hosts, v, flagged=False, n=25):
    for i in range(n):
        t = start + i * (HOUR / n)
        for h in hosts:
            l.observe(t, h, v(h) if callable(v) else v, flagged)
    return l.maybe_update(start + HOUR)


HOSTS = [f"10.0.0.{i}" for i in range(12)]


def test_starts_at_the_tuned_thresholds_as_version_1(store):
    l = learner(store)
    assert l.version == 1 and l.thresholds == {k: float(v) for k, v in DEFAULTS.items()}
    rows = store.history("net")
    assert {r["source"] for r in rows} == {"initial"} and all(r["old_value"] is None for r in rows)


def test_rise_is_limited_per_window_and_by_the_hard_bound(store):
    l = learner(store)
    seen = []
    for w in range(40):
        feed_window(l, w * HOUR, HOSTS, values(dns_avg=5000.0, dns_count=5000, ports=500))
        seen.append(dict(l.thresholds))
    previous = {k: float(v) for k, v in DEFAULTS.items()}
    for th in seen:
        for rule, value in th.items():
            low, high = DEFAULT_BOUNDS[rule]
            assert low <= value <= high
            assert value <= previous[rule] * 1.10 + 1.0        # +10% per window (+1 for whole-number rounding)
        previous = th
    assert max(v["R-DNS-LARGE-QUERY"] for v in seen) <= DEFAULT_BOUNDS["R-DNS-LARGE-QUERY"][1]


def test_fall_is_limited_per_window_and_stops_at_the_lower_bound(store):
    l = learner(store, WIDE)
    before = l.thresholds["R-DNS-VOLUME-HIGH"]
    feed_window(l, 0, HOSTS, values(dns_count=3))
    assert l.thresholds["R-DNS-VOLUME-HIGH"] == pytest.approx(before * 0.8)
    for w in range(1, 30):
        feed_window(l, w * HOUR, HOSTS, values(dns_count=3))
    assert l.thresholds["R-DNS-VOLUME-HIGH"] == WIDE_BOUNDS["R-DNS-VOLUME-HIGH"][0]
    assert l.thresholds["R-DNS-LARGE-QUERY"] == WIDE_BOUNDS["R-DNS-LARGE-QUERY"][0]


def test_default_never_goes_below_the_tuned_thresholds(store):
    """Decision of 14 Dec 2026: the floor is the validated value; quiet traffic cannot lower it."""
    l = learner(store)
    for w in range(20):
        feed_window(l, w * HOUR, HOSTS, values(ports=1, dns_count=1, dns_avg=60.0))
    assert l.thresholds == {k: float(v) for k, v in DEFAULTS.items()} and l.version == 1
    assert all(DEFAULT_BOUNDS[r][0] == float(v) for r, v in DEFAULTS.items())


def test_flagged_flows_are_never_learned(store):
    l = learner(store)
    for w in range(5):
        assert feed_window(l, w * HOUR, HOSTS, values(dns_avg=60.0, dns_count=2), flagged=True) == []
    assert l.version == 1


def test_warm_up_and_feedback_only_hold_the_baseline(store):
    l = learner(store, AdaptivePolicy(bounds=WIDE_BOUNDS, warmup_s=3 * HOUR))
    for w in range(2):          # updates at 1 h and 2 h of event time: still warming up
        assert feed_window(l, w * HOUR, HOSTS, values(dns_count=3)) == []
    assert feed_window(l, 2 * HOUR, HOSTS, values(dns_count=3))           # at 3 h: warm-up over
    f = learner(ThresholdStore(store.db_path + ".3"), AdaptivePolicy(bounds=WIDE_BOUNDS, feedback_only=True))
    for w in range(5):
        assert feed_window(f, w * HOUR, HOSTS, values(dns_count=3)) == []


def test_a_flagged_host_is_left_out_for_one_baseline_window(store):
    policy = AdaptivePolicy(min_hosts=3)
    l = learner(store, policy)
    l.observe(0.0, "10.0.0.66", values(), True)              # raised an alert at t=0
    for i in range(30):
        l.observe(10.0 + i, "10.0.0.66", values(dns_avg=999.0), False)
    assert "10.0.0.66" not in l._samples
    l.observe(policy.baseline_window_s + 1, "10.0.0.66", values(), False)
    assert "10.0.0.66" in l._samples


def test_one_poisoning_host_cannot_move_the_threshold(store):
    """A host that stays just under the rule (never flagged) is dropped by the trim."""
    clean, poisoned = learner(store, WIDE), learner(ThresholdStore(store.db_path + ".2"), WIDE)
    normal = lambda h: values(dns_avg=200.0, dns_count=4)
    attacker = lambda h: values(dns_avg=449.0, dns_count=999) if h == "10.0.0.66" else normal(h)
    for w in range(10):
        feed_window(clean, w * HOUR, HOSTS, normal)
        feed_window(poisoned, w * HOUR, HOSTS + ["10.0.0.66"], attacker)
    assert poisoned.thresholds == clean.thresholds


def test_drift_guard_pauses_rises_and_reset_restores(store):
    policy = AdaptivePolicy(max_consecutive_up=3, bounds={**DEFAULT_BOUNDS, "R-DNS-LARGE-QUERY": (350.0, 2000.0)})
    l = learner(store, policy)
    level = [500.0]

    def rising(h):
        return values(dns_avg=level[0])
    for w in range(8):
        feed_window(l, w * HOUR, HOSTS, rising)
        level[0] *= 1.3
    ups = [r for r in store.history("net") if r["rule_id"] == "R-DNS-LARGE-QUERY" and r["source"] != "initial"]
    assert len(ups) == 3                                     # then the guard holds it
    events = store.events("net")
    assert any(e["kind"] == "drift_guard" and e["rule_id"] == "R-DNS-LARGE-QUERY" for e in events)

    version = store.reset("net", analyst="Omar")
    assert store.thresholds_at("net") == {k: float(v) for k, v in DEFAULTS.items()}
    assert {r["source"] for r in store.history("net") if r["version"] == version} == {"analyst_reset"}
    assert l.refresh() and l.version == version and l.thresholds["R-DNS-LARGE-QUERY"] == 450.0
    assert "R-DNS-LARGE-QUERY" not in l._blocked_up


def test_every_change_is_a_logged_version(store):
    l = learner(store, WIDE)
    for w in range(4):
        feed_window(l, w * HOUR, HOSTS, values(dns_count=3, dns_avg=120.0, ports=2))
    rows = store.history("net")
    versions = sorted({r["version"] for r in rows})
    assert versions == list(range(1, len(versions) + 1)) and len(versions) > 1
    for r in rows:
        assert r["reason"] and r["changed_at"].endswith("Z") and r["new_value"] is not None
        if r["source"] != "initial":
            assert r["old_value"] is not None and r["event_time"].endswith("Z")
    # the log reproduces the thresholds of any version
    assert store.thresholds_at("net", versions[-1]) == l.thresholds
    assert store.thresholds_at("net", 1) == {k: float(v) for k, v in DEFAULTS.items()}


def test_rejected_alerts_raise_and_confirmed_alerts_cap(store):
    alerts = {
        "alert-fp1": {"src_ip": "10.0.0.1", "rule_hits": ["R-DNS-LARGE-QUERY"],
                      "rules": {"values": values(dns_avg=470.0)}},
        "alert-fp2": {"src_ip": "10.0.0.2", "rule_hits": ["R-DNS-LARGE-QUERY"],
                      "rules": {"values": values(dns_avg=480.0)}},
        "alert-tp": {"src_ip": "10.0.0.9", "rule_hits": ["R-DNS-LARGE-QUERY"],
                     "rules": {"values": values(dns_avg=455.0)}},
    }
    l = learner(store, lookup=alerts.get)
    store.add_feedback("alert-fp1", "net", "rejected", "Lama")
    store.add_feedback("alert-fp2", "net", "rejected", "Lama")
    feed_window(l, 0, HOSTS, values(dns_avg=300.0))          # baseline alone would keep it near 450
    assert l.thresholds["R-DNS-LARGE-QUERY"] == pytest.approx(min(480 * 1.05, 450 * 1.10), abs=0.1)
    change = next(r for r in store.history("net") if r["rule_id"] == "R-DNS-LARGE-QUERY" and r["version"] == 2)
    assert "feedback" in change["source"] and "rejected alerts" in change["reason"]

    store.add_feedback("alert-tp", "net", "confirmed", "Lama")
    feed_window(l, HOUR, HOSTS, values(dns_avg=300.0))
    assert l.thresholds["R-DNS-LARGE-QUERY"] <= 455.0
    assert "10.0.0.9" in l._confirmed_hosts                  # never learned from again


def test_bad_configuration_is_refused(store):
    with pytest.raises(ValueError):
        AdaptivePolicy(bounds={"R-UNKNOWN": (1, 2)})
    with pytest.raises(ValueError):
        AdaptivePolicy(max_step_up=1.5)
    with pytest.raises(ValueError):
        AdaptiveRuleThresholds("net", {**DEFAULTS, "R-DNS-LARGE-QUERY": 5000}, store)
    with pytest.raises(ValueError):
        store.add_feedback("alert-x", "net", "maybe")


def test_reset_needs_a_known_network(store):
    with pytest.raises(LookupError):
        store.reset("unknown")


def test_reads_do_not_create_tables(tmp_path):
    store = ThresholdStore(tmp_path / "missing.db")
    assert store.history() == [] and store.feedback() == [] and store.events() == []
    assert not (tmp_path / "missing.db").exists()
