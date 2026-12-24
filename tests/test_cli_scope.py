"""CLI scope enforcement regression tests; scanners are always mocked."""
import pytest
import vapt_tool

def test_cli_refuses_scan_when_scope_is_empty(monkeypatch):
    called = []
    monkeypatch.delenv("VAPT_SCAN_ALLOWED_TARGETS", raising=False)
    monkeypatch.setattr(vapt_tool.config, "get", lambda key, default=None: [])
    monkeypatch.setattr(vapt_tool, "_get_scanner", lambda scan_type: called.append(scan_type))
    with pytest.raises(SystemExit) as exc:
        vapt_tool.run_scan("https://example.com", "web", no_report=True)
    assert exc.value.code == 2
    assert called == []

def test_cli_refuses_target_outside_exact_scope(monkeypatch):
    called = []
    monkeypatch.setenv("VAPT_SCAN_ALLOWED_TARGETS", "approved.example")
    monkeypatch.setattr(vapt_tool, "_get_scanner", lambda scan_type: called.append(scan_type))
    with pytest.raises(SystemExit) as exc:
        vapt_tool.run_scan("https://sub.approved.example", "web", no_report=True)
    assert exc.value.code == 2
    assert called == []

def test_cli_runs_only_exactly_allowlisted_target(monkeypatch):
    class FakeScanner:
        def run(self, target):
            return {"target": target, "summary": {}, "vulnerabilities": []}
    monkeypatch.setenv("VAPT_SCAN_ALLOWED_TARGETS", "approved.example")
    monkeypatch.setattr(vapt_tool, "_get_scanner", lambda scan_type: FakeScanner)
    vapt_tool.run_scan("https://approved.example/path", "web", no_report=True)

def test_legacy_cli_refuses_out_of_scope_target(monkeypatch):
    import src.main as legacy_main
    monkeypatch.setenv("VAPT_SCAN_ALLOWED_TARGETS", "approved.example")
    with pytest.raises(SystemExit) as exc:
        legacy_main.run_scan("https://not-approved.example", "web")
    assert exc.value.code == 2
