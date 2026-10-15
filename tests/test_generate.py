from evals.generate import Groups, bump


def test_groups_join_records_that_share_an_alias():
    groups = Groups(
        [
            ("GHSA-aaaa-bbbb-cccc", ["CVE-2024-0001"]),
            ("PYSEC-2024-1", ["CVE-2024-0001", "GHSA-aaaa-bbbb-cccc"]),
            ("GHSA-dddd-eeee-ffff", ["CVE-2024-0002"]),
        ]
    )
    assert groups.of["PYSEC-2024-1"] == ["GHSA-aaaa-bbbb-cccc", "PYSEC-2024-1"]
    assert groups.of["GHSA-dddd-eeee-ffff"] == ["GHSA-dddd-eeee-ffff"]
    assert groups.query_id("PYSEC-2024-1") == "CVE-2024-0001"


def test_query_id_falls_back_to_the_advisory_id_without_a_cve():
    groups = Groups([("GHSA-aaaa-bbbb-cccc", [])])
    assert groups.query_id("GHSA-aaaa-bbbb-cccc") == "GHSA-aaaa-bbbb-cccc"


def test_bump_makes_patch_neighbors_only_for_plain_versions():
    assert bump("4.17.19", -1) == "4.17.18"
    assert bump("1.2.0", 1) == "1.2.1"
    assert bump("1.2.0", -1) is None
    assert bump("2.0rc1", -1) is None


def test_group_maps_ids_and_aliases_to_the_same_group():
    groups = Groups(
        [("GHSA-aaaa-bbbb-cccc", ["CVE-2024-0001"]), ("PYSEC-2024-1", ["CVE-2024-0001"])]
    )
    assert groups.group("CVE-2024-0001") == ("GHSA-aaaa-bbbb-cccc", "PYSEC-2024-1")
    assert groups.group("PYSEC-2024-1") == ("GHSA-aaaa-bbbb-cccc", "PYSEC-2024-1")
    assert groups.group("CVE-1999-0001") is None
