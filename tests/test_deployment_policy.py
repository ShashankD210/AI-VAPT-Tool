"""Regression checks for the Docker egress boundary template."""
from pathlib import Path

import yaml


def test_compose_pins_vapt_and_redis_to_dedicated_bridge():
    compose = yaml.safe_load(Path("compose.yaml").read_text(encoding="utf-8"))
    network = compose["networks"]["vapt-internal"]
    assert network["ipam"]["config"][0]["subnet"] == "172.30.0.0/24"
    assert network["enable_ipv6"] is False
    assert compose["services"]["vapt"]["networks"]["vapt-internal"]["ipv4_address"] == "172.30.0.10"
    assert compose["services"]["redis"]["networks"]["vapt-internal"]["ipv4_address"] == "172.30.0.20"


def test_nftables_policy_allows_only_explicit_private_exceptions_before_deny():
    policy = Path("deployment/nftables-vapt-egress.nft").read_text(encoding="utf-8")
    redis_allow = policy.index("ip saddr 172.30.0.10 ip daddr 172.30.0.20 accept")
    approved_allow = policy.index("ip saddr 172.30.0.10 ip daddr @approved_private_targets_v4 accept")
    private_drop = policy.index("ip saddr 172.30.0.10 ip daddr {")
    assert redis_allow < approved_allow < private_drop
    for network in ("10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16"):
        assert network in policy
