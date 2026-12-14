
from datetime import datetime
import pytest

import detections
import phishing
import sec_utils
import triage
import vulnreview


@pytest.fixture(scope="module")
def auth():
    return triage.load_auth()


def test_auth_log_has_failed_logins(auth):
    assert sum(e["event"] == "failed" for e in auth) == 162


def test_defang_every_dot():
    assert sec_utils.defang(
        "http://a.b.example/x"
    ) == "hxxp://a[.]b[.]example/x"


def test_cvss_known_vector():
    assert vulnreview.cvss31_base_score(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    ) == 9.8


def test_lookalike_domain():
    assert phishing.is_lookalike("sembaruthl.example") is True


def test_parse_syslog_normal_date():
    assert sec_utils.parse_syslog_ts(
        "Nov 18 02:10:03", 2026
    ) == datetime(2026, 11, 18, 2, 10, 3)


def test_parse_syslog_single_digit_day():
    assert sec_utils.parse_syslog_ts(
        "Nov  8 02:10:03", 2026
    ) == datetime(2026, 11, 8, 2, 10, 3)


def test_private_ip_10_range():
    assert sec_utils.is_private_ip("10.20.0.31") is True


def test_private_ip_172_range():
    assert sec_utils.is_private_ip("172.31.5.1") is True


def test_private_ip_192_range():
    assert sec_utils.is_private_ip("192.168.1.1") is True


def test_public_ip():
    assert sec_utils.is_private_ip("203.0.113.45") is False


def test_100_range_is_not_private():
    assert sec_utils.is_private_ip("100.64.0.1") is False


def test_entropy_repeated_characters():
    assert sec_utils.shannon_entropy("aaaa") == 0.0


def test_entropy_two_characters():
    assert sec_utils.shannon_entropy("ab") == 1.0


def test_entropy_four_unique_characters():
    assert sec_utils.shannon_entropy("abcd") == 2.0


def test_entropy_empty_string():
    assert sec_utils.shannon_entropy("") == 0.0


def test_cvss_roundup():
    assert sec_utils.roundup(4.02) == 4.1
    assert sec_utils.roundup(4.0) == 4.0
    assert sec_utils.roundup(7.51) == 7.6


def test_cvss_roundup_float_precision():
    assert sec_utils.roundup(4.000000001) == 4.0


def test_cvss_severity_boundaries():
    assert sec_utils.cvss_severity(8.9) == "High"
    assert sec_utils.cvss_severity(9.0) == "Critical"
    assert sec_utils.cvss_severity(10.0) == "Critical"
