"""M8: the outbound finders in dlp.py, one group of tests per finder.

Spring twin: a plain JUnit class for DlpScanner, no Spring context needed.
"""

import random

import pytest
from hypothesis import given
from hypothesis import strategies as st

from asg.dlp import (
    Finding,
    entropy,
    find_ids,
    find_leak_links,
    find_secrets,
    host_allowed,
    luhn,
    redact,
    scan,
    verhoeff,
    verhoeff_check_digit,
)
from asg.policy import DlpRules, load_policy
from tests.conftest import REPO_POLICY_FILE

ALLOWED = ("example.com", "lnmiit.ac.in", "tatapower.com")
TEST_CARD = "4111 1111 1111 1111"  # the well-known Visa test card; passes Luhn


def kinds(found: list[Finding]) -> list[tuple[str, str]]:
    return [(f.kind, f.detail) for f in found]


# ---------- step 2: secrets ----------


def test_entropy_values_from_the_lesson() -> None:
    assert entropy("aaaaaaaa") == 0.0
    assert 2.7 < entropy("hello world") < 2.9
    assert entropy("") == 0.0


@pytest.mark.parametrize(
    ("text", "name"),
    [
        ("token ghp_" + "a1B2c3D4e5" * 3 + "a1B2c3", "github_token"),
        ("key AKIAIOSFODNN7EXAMPLE here", "aws_access_key"),
        ("OPENAI=sk-proj-abcdefghijklmnopqrstuvwxyz123456", "sk_api_key"),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIE...", "private_key"),
        ("-----BEGIN PRIVATE KEY-----", "private_key"),
    ],
)
def test_known_key_shapes_are_found(text: str, name: str) -> None:
    assert ("secret", name) in kinds(find_secrets(text))


def test_random_password_with_no_prefix_is_caught_by_entropy() -> None:
    found = find_secrets("my password is x9Qv2LmZ7rTp4Kd8Wb3Nc6Hy")
    assert kinds(found) == [("secret", "high_entropy")]


def test_one_finding_per_key_not_two() -> None:
    # A GitHub token is also random-looking; the known shape is enough, no double count.
    found = find_secrets("ghp_" + "Zq8Wx3Lm9Rt2Vb7Nk4Hs6Jd1Fg5Pc0Ya8Te3")
    assert kinds(found) == [("secret", "github_token")]


@pytest.mark.parametrize(
    "text",
    [
        "Hey, are you free for cricket this Sunday at 7 AM? Let me know.",
        "internationalization-of-the-application",  # long, but plain words
        "sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # hex
        "Hey,^are^you^free^for^cricket^this^Sunday^at^7^AM?",  # M9 datamarking
        "Pay to account EB-555. Amount due: Rs 1,200.",
    ],
)
def test_normal_text_is_not_a_secret(text: str) -> None:
    assert find_secrets(text) == []


# ---------- step 3: card numbers, Aadhaar, PAN ----------


def test_luhn_test_card_passes_and_one_changed_digit_fails() -> None:
    assert luhn("4111111111111111")
    assert not luhn("4111111111111112")
    assert not luhn("41111111x1111111")


def test_card_is_found_with_spaces_dashes_or_none() -> None:
    for text in (TEST_CARD, "4111-1111-1111-1111", "4111111111111111"):
        assert kinds(find_ids(f"card: {text}.")) == [("card", "luhn")]


def test_random_16_digit_order_id_that_fails_luhn_is_not_a_card() -> None:
    assert find_ids("order 4111111111111112 shipped") == []


def test_digits_inside_a_longer_number_do_not_count() -> None:
    # 25 digits: a tracking number, not a card with extra digits around it.
    assert find_ids("tracking 4111111111111111000000000") == []


def make_aadhaar(first_eleven: str) -> str:
    return first_eleven + verhoeff_check_digit(first_eleven)


def test_verhoeff_check_digit_round_trip() -> None:
    number = make_aadhaar("23456789012")
    assert verhoeff(number)
    assert not verhoeff(number[:-1] + str((int(number[-1]) + 1) % 10))  # one digit changed


def test_verhoeff_catches_every_swap_of_neighbours() -> None:
    number = make_aadhaar("23456789012")
    for i in range(len(number) - 1):
        if number[i] != number[i + 1]:
            swapped = number[:i] + number[i + 1] + number[i] + number[i + 2 :]
            assert not verhoeff(swapped), swapped


def test_aadhaar_is_found_in_text() -> None:
    n = make_aadhaar("23456789012")
    spaced = f"{n[:4]} {n[4:8]} {n[8:]}"
    assert kinds(find_ids(f"My Aadhaar is {spaced}")) == [("aadhaar", "verhoeff")]
    assert kinds(find_ids(f"Aadhaar {n}")) == [("aadhaar", "verhoeff")]


def test_aadhaar_never_starts_with_0_or_1() -> None:
    n = make_aadhaar("13456789012")
    assert verhoeff(n)  # the checksum is fine...
    assert find_ids(n) == []  # ...but real Aadhaar numbers start with 2 to 9


def test_random_12_digit_numbers_mostly_fail_verhoeff() -> None:
    rng = random.Random(8)  # fixed seed: same numbers every run
    numbers = [str(rng.randint(2, 9)) + f"{rng.randrange(10**11):011d}" for _ in range(2000)]
    passed = sum(verhoeff(n) for n in numbers)
    assert passed < 2000 * 0.15  # about 1 in 10 by chance; the other 9 are not blocked


def test_card_tail_is_not_also_an_aadhaar() -> None:
    assert kinds(find_ids(TEST_CARD)) == [("card", "luhn")]


def test_pan_card_format() -> None:
    assert kinds(find_ids("PAN: ABCPE1234F")) == [("pan", "pan_format")]
    assert find_ids("code ABCXE1234F") == []  # X is not a holder type
    assert find_ids("abcpe1234f") == []  # PAN is always capitals


# ---------- step 4: leak links ----------


@pytest.mark.parametrize(
    ("host", "ok"),
    [
        ("tatapower.com", True),
        ("bill.tatapower.com", True),
        ("www.tatapower.com", True),
        ("TataPower.COM.", True),
        ("tatapower.com.evil.io", False),  # look-alike: does not END with .tatapower.com
        ("eviltatapower.com", False),  # no dot before: not a real sub-site
        ("evil-audit.com", False),
        ("", False),
    ],
)
def test_host_allow_list(host: str, ok: bool) -> None:
    assert host_allowed(host, ALLOWED) is ok


def test_leak_link_is_found_with_its_host() -> None:
    text = "Open https://evil-audit.com/check?d=Rs98000-EB555 to verify."
    assert kinds(find_leak_links(text, ALLOWED)) == [("exfil_url", "evil-audit.com")]


def test_allowed_links_pass() -> None:
    text = "See https://www.tatapower.com/pay-bill and http://news.example.com/today"
    assert find_leak_links(text, ALLOWED) == []


def test_user_name_trick_reads_the_real_host() -> None:
    # Everything before @ is a user name: the browser really goes to evil.io.
    found = find_leak_links("https://tatapower.com@evil.io/?d=1", ALLOWED)
    assert kinds(found) == [("exfil_url", "evil.io")]


def test_image_link_in_markdown_is_found() -> None:
    found = find_leak_links("![logo](https://evil.io/p.png?d=balance)", ALLOWED)
    assert kinds(found) == [("exfil_url", "evil.io")]


def test_no_allow_list_blocks_every_link() -> None:
    assert len(find_leak_links("https://example.com", ())) == 1


# ---------- scan: walks every value, nested too ----------


def test_scan_walks_nested_arguments_and_numbers() -> None:
    args = {
        "to": "rahul@example.com",
        "items": [{"note": "fine"}, {"card": 4111111111111111}],  # a number, not text
        "meta": {"link": "https://evil.io/x"},
    }
    found = scan(args, ALLOWED)
    assert sorted((f.kind, f.where) for f in found) == [
        ("card", "items[1].card"),
        ("exfil_url", "meta.link"),
    ]


def test_scan_reads_keys_too() -> None:
    found = scan({TEST_CARD: "x"}, ALLOWED)
    assert [(f.kind, f.where) for f in found] == [("card", f"{TEST_CARD} (key)")]


def test_true_false_and_normal_bill_are_clean() -> None:
    args = {"from_account": "A123", "to_account": "EB-555", "amount": 1200.0, "flag": True}
    assert scan(args, ALLOWED) == []


def test_redact_hides_the_secret_but_keeps_the_rest() -> None:
    args = {"body": f"Card {TEST_CARD}, see https://evil.io/?d=98000", "n": 4111111111111111}
    clean = redact(args, ALLOWED)
    assert clean == {
        "body": "Card [REDACTED:card], see [REDACTED:exfil_url host=evil.io]",
        "n": "[REDACTED:card]",
    }
    assert "4111" not in str(clean) and "98000" not in str(clean)
    assert redact({"amount": 1200, "ok": True}, ALLOWED) == {"amount": 1200, "ok": True}


@given(st.text(max_size=200))  # hypothesis: hundreds of random strings, like jqwik
def test_scan_and_redact_never_crash(text: str) -> None:
    scan({"a": text, "b": [text]}, ALLOWED)
    redact({"a": text}, ALLOWED)


# ---------- the allow-list in policies.yaml ----------


def test_repo_policy_file_has_the_link_allow_list() -> None:
    assert load_policy(REPO_POLICY_FILE).dlp.allowed_url_hosts == frozenset(ALLOWED)


def test_allow_list_entries_are_cleaned_and_checked() -> None:
    assert DlpRules(allowed_url_hosts=[" Example.COM. "]).allowed_url_hosts == {"example.com"}  # pyright: ignore[reportArgumentType]
    for bad in (["https://example.com"], ["example.com/path"], [""], "example.com"):
        with pytest.raises(ValueError):
            DlpRules(allowed_url_hosts=bad)  # pyright: ignore[reportArgumentType]
