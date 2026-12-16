from unittest.mock import MagicMock, patch

import pytest
import requests

from breachguard.breach import BreachCheckError, check_breach, sha1_hash

PASSWORD_HASH = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"  # SHA-1 of "password"
SUFFIX = PASSWORD_HASH[5:]


def fake_response(text):
    resp = MagicMock()
    resp.text = text
    return resp


def test_sha1_known_value():
    assert sha1_hash("password") == PASSWORD_HASH


@patch("breachguard.breach.requests.get")
def test_found_returns_count_and_sends_only_prefix(mock_get):
    mock_get.return_value = fake_response(f"AAAAA11111:2\r\n{SUFFIX}:3861493")
    assert check_breach("password") == 3861493
    url = mock_get.call_args[0][0]
    assert url.endswith("/5BAA6")
    assert "password" not in url.lower().replace("pwnedpasswords", "")


@patch("breachguard.breach.requests.get")
def test_not_found_returns_zero(mock_get):
    mock_get.return_value = fake_response("AAAAA11111:2\r\nBBBBB22222:5")
    assert check_breach("password") == 0


@patch("breachguard.breach.requests.get")
def test_padded_entry_with_zero_count_is_not_a_breach(mock_get):
    mock_get.return_value = fake_response(f"{SUFFIX}:0")
    assert check_breach("password") == 0


@patch("breachguard.breach.requests.get", side_effect=requests.ConnectionError("down"))
def test_network_error_raises_breach_check_error(_):
    with pytest.raises(BreachCheckError):
        check_breach("password")
