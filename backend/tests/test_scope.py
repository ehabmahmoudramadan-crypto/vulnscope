import pytest

from app.scope import OutOfScope, allowlist, assert_in_scope


@pytest.fixture(autouse=True)
def demo_scope(monkeypatch):
    monkeypatch.setenv("DEMO_TARGET_URL", "http://demo/")
    monkeypatch.setenv("SCOPE_ALLOWLIST", "demo,localhost")


def test_allowlisted_host_passes():
    assert assert_in_scope("http://demo/index.html") == "http://demo/index.html"


def test_other_host_is_refused():
    with pytest.raises(OutOfScope):
        assert_in_scope("https://example.com/")


def test_credentials_in_url_are_refused():
    with pytest.raises(OutOfScope):
        assert_in_scope("http://user:pass@demo/")


def test_other_scheme_is_refused():
    with pytest.raises(OutOfScope):
        assert_in_scope("file:///etc/passwd")


def test_allowlist_includes_the_target_host():
    assert "demo" in allowlist()
