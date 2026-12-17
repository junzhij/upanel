import base64
import pytest

from shared.validators import (
    ValidationError,
    is_subdomain_or_equal,
    validate_client_max_body,
    validate_domain,
    validate_home_dir,
    validate_json_object,
    validate_password,
    validate_pem_bundle,
    validate_port,
    validate_port_block,
    validate_ssh_pubkey_line,
    validate_subdomain_label,
    validate_username,
)


def _fake_ed25519(seed: bytes = b"upanel-test-key-blob-0123456789abcdef") -> str:
    return f"ssh-ed25519 {base64.b64encode(seed).decode('ascii')} alice@host"


def test_username_valid_and_invalid():
    assert validate_username("alice") == "alice"
    assert validate_username("dev_01-a") == "dev_01-a"

    for bad in ["root", "upanel", "admin", "me", "Alice", "1alice", "a", "../etc", "a;id", "a b"]:
        with pytest.raises(ValidationError):
            validate_username(bad)

    assert validate_username("admin", allow_reserved=True) == "admin"
    with pytest.raises(ValidationError):
        validate_username("root", allow_reserved=True)


def test_home_dir_validation():
    assert validate_home_dir("/mnt/data/home/alice", "alice") == "/mnt/data/home/alice"
    for bad in ["/home/alice", "/mnt/data/home/bob", "/mnt/data/home/../etc", "relative/alice"]:
        with pytest.raises(ValidationError):
            validate_home_dir(bad, "alice")


def test_ssh_pubkey_rejects_options_and_multiline():
    ktype, norm, comment = validate_ssh_pubkey_line(_fake_ed25519())
    assert ktype == "ssh-ed25519"
    assert comment == "alice@host"
    assert "alice@host" not in norm
    assert len(norm.split()) == 2

    raw = _fake_ed25519()
    for bad in [
        f'command="/bin/sh" {raw}',
        f'environment="FOO=bar" {raw}',
        f"{raw}\n{raw}",
        f"{raw}\r{raw}",
        "ssh-ed25519 not-valid-base64!!!",
        "ssh-dss AAAAB3NzaC1kc3MAAACB",
        "",
        "onlyone",
    ]:
        with pytest.raises(ValidationError):
            validate_ssh_pubkey_line(bad)


def test_domains_and_subdomains():
    assert validate_subdomain_label("Blog-01") == "blog-01"
    for bad in ["a.b", "-bad", "bad-", "bad_label", "bad space", "", "a" * 64]:
        with pytest.raises(ValidationError):
            validate_subdomain_label(bad)

    assert validate_domain("Example.COM.") == "example.com"
    assert validate_domain("sub.example.com") == "sub.example.com"
    for bad in ["localhost", "a..b.com", "-a.com", "a.123", "bad host.com", "*.example.com"]:
        with pytest.raises(ValidationError):
            validate_domain(bad)

    assert is_subdomain_or_equal("example.com", "example.com")
    assert is_subdomain_or_equal("a.b.example.com", "example.com")
    assert not is_subdomain_or_equal("notexample.com", "example.com")


def test_ports_and_client_max_body():
    assert validate_port(20000) == 20000
    for bad in [80, 1023, 65536, -1, True, "20000"]:
        with pytest.raises(ValidationError):
            validate_port(bad)

    assert validate_port_block(20000, 20099) == (20000, 20099)
    with pytest.raises(ValidationError):
        validate_port_block(20100, 20000)
    with pytest.raises(ValidationError):
        validate_port_block(20000, 40000)

    assert validate_client_max_body("100M") == "100m"
    for bad in ["0m", "100m; return 200", "-5m", "100", "99999m"]:
        with pytest.raises(ValidationError):
            validate_client_max_body(bad)


def test_json_object_and_pem_and_password():
    obj, fmt = validate_json_object('{"a":1}')
    assert obj == {"a": 1}
    assert '"a": 1' in fmt

    with pytest.raises(ValidationError):
        validate_json_object("[1, 2]")
    with pytest.raises(ValidationError):
        validate_json_object("{bad")
    with pytest.raises(ValidationError):
        validate_json_object('{"x":"' + ("a" * 300_000) + '"}')

    c, k = validate_pem_bundle(
        "-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----",
        "-----BEGIN PRIVATE KEY-----\nXYZ\n-----END PRIVATE KEY-----",
    )
    assert c.endswith("\n") and k.endswith("\n")
    with pytest.raises(ValidationError):
        validate_pem_bundle("not a cert", "not a key")

    with pytest.raises(ValidationError):
        validate_password("short")
    assert validate_password("long-enough-pw") == "long-enough-pw"
