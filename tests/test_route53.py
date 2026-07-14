"""Tests for pure Route 53 helpers (zone selection, record conversion) — no AWS calls."""

from dnsdoctor.aws import route53


def _zone(name, private=False):
    return {"Id": f"/hostedzone/{name}", "Name": name, "Config": {"PrivateZone": private}}


def test_selects_most_specific_public_zone():
    zones = [_zone("example.com."), _zone("api.example.com.")]
    selected = route53._select_zone("api.example.com", zones)
    assert selected["Name"] == "api.example.com."


def test_falls_back_to_parent_zone():
    zones = [_zone("example.com.")]
    selected = route53._select_zone("www.example.com", zones)
    assert selected["Name"] == "example.com."


def test_skips_private_zone():
    zones = [_zone("example.com.", private=True)]
    assert route53._select_zone("example.com", zones) is None


def test_no_matching_zone():
    zones = [_zone("other.com.")]
    assert route53._select_zone("example.com", zones) is None


def test_record_from_rrset_standard():
    rrset = {
        "Name": "www.example.com.",
        "Type": "A",
        "TTL": 300,
        "ResourceRecords": [{"Value": "1.2.3.4"}, {"Value": "5.6.7.8"}],
    }
    rec = route53._record_from_rrset(rrset)
    assert rec.name == "www.example.com"
    assert rec.type == "A"
    assert rec.ttl == 300
    assert rec.values == ["1.2.3.4", "5.6.7.8"]
    assert rec.is_alias is False


def test_record_from_rrset_alias():
    rrset = {
        "Name": "example.com.",
        "Type": "A",
        "AliasTarget": {"DNSName": "d123.cloudfront.net.", "HostedZoneId": "Z2"},
    }
    rec = route53._record_from_rrset(rrset)
    assert rec.is_alias is True
    assert rec.alias_target == "d123.cloudfront.net"
