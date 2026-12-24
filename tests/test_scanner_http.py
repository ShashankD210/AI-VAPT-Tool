"""Mocked scanner integration checks; no real target traffic is generated."""
from unittest.mock import Mock, patch

from src.scanners.api.scanner import APIScanner
from src.scanners.cloud.scanner import CloudScanner
from src.scanners.web.scanner import WebScanner


def test_web_scanner_uses_verified_tls_and_does_not_follow_redirects():
    response = Mock()
    response.headers = {
        "x-frame-options": "DENY",
        "x-content-type-options": "nosniff",
        "x-xss-protection": "0",
        "content-security-policy": "default-src 'self'",
        "strict-transport-security": "max-age=31536000",
    }
    response.text = "<html>ordinary page</html>"
    with patch("requests.get", return_value=response) as get:
        result = WebScanner().run("https://unit.test")
    get.assert_called_once_with(
        "https://unit.test", timeout=10, verify=True, allow_redirects=False
    )
    assert result["status"] == "completed"
    assert result["vulnerabilities"] == []


def test_api_scanner_disables_redirects_for_each_probe():
    response = Mock()
    response.headers = {"content-security-policy": "default-src 'self'"}
    response.text = ""
    with patch("requests.get", return_value=response) as get:
        result = APIScanner().run("https://unit.test")
    assert get.call_count == 7
    assert all(call.kwargs["verify"] is True for call in get.call_args_list)
    assert all(call.kwargs["allow_redirects"] is False for call in get.call_args_list)
    assert result["endpoints_tested"] == 7


def test_cloud_scanner_disables_redirects_and_does_not_flag_denied_storage():
    response = Mock()
    response.status_code = 403
    with patch("requests.get", return_value=response) as get:
        result = CloudScanner().run("https://bucket.s3.amazonaws.com")
    get.assert_called_once_with(
        "https://bucket.s3.amazonaws.com",
        timeout=5,
        verify=True,
        allow_redirects=False,
    )
    assert result["vulnerabilities"] == []
