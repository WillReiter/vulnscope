import pytest

from api.versions import in_interval, is_affected, semver_key, version_key


def test_semver_precedence_follows_the_spec_example():
    # semver.org section 11: 1.0.0-alpha < 1.0.0-alpha.1 < ... < 1.0.0-rc.1 < 1.0.0
    ordered = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
    ]
    assert sorted(ordered, key=semver_key) == ordered


def test_semver_compares_numbers_numerically_and_ignores_build_metadata():
    assert semver_key("4.17.9") < semver_key("4.17.19")
    assert semver_key("1.2.3+build.5") == semver_key("1.2.3")
    assert semver_key("v1.2.3") == semver_key("1.2.3")


def test_unparsable_and_unsupported_versions_raise():
    with pytest.raises(ValueError):
        semver_key("1.2")
    with pytest.raises(ValueError):
        version_key("PyPI", "not a version")
    with pytest.raises(ValueError):
        version_key("Maven", "1.0.0")


def test_pypi_uses_pep440_ordering():
    assert version_key("PyPI", "2.0rc1") < version_key("PyPI", "2.0")
    assert version_key("PyPI", "1.0.post1") > version_key("PyPI", "1.0")


@pytest.mark.parametrize(
    ("version", "expected"),
    [("4.17.15", True), ("4.17.18", True), ("4.17.19", False), ("5.0.0", False)],
)
def test_fixed_bound_is_exclusive(version, expected):
    assert in_interval("npm", version, "0", "4.17.19", None) is expected


def test_last_affected_bound_is_inclusive_and_introduced_is_inclusive():
    assert in_interval("PyPI", "2.3.1", "1.0", None, "2.3.1")
    assert not in_interval("PyPI", "2.3.2", "1.0", None, "2.3.1")
    assert in_interval("PyPI", "1.0", "1.0", None, "2.3.1")
    assert not in_interval("PyPI", "0.9", "1.0", None, "2.3.1")


def test_open_ended_interval_covers_everything_from_introduced():
    assert in_interval("npm", "99.0.0", "1.0.0", None, None)
    assert not in_interval("npm", "0.9.0", "1.0.0", None, None)


def test_is_affected_checks_every_interval_and_explicit_versions():
    intervals = [("1.0.0", "1.2.0", None), ("2.0.0", "2.0.3", None)]
    assert is_affected("npm", "2.0.1", intervals)
    assert not is_affected("npm", "1.5.0", intervals)
    assert is_affected("npm", "9.2.2", [], explicit=["9.2.2"])
