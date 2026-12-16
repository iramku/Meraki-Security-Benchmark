import json
import unittest
from unittest import mock

import requests

from meraki_audit.client import MerakiClient
from meraki_audit.model import Config, Row, Status, make_row_id

BASE = "https://api.meraki.com/api/v1"


def response(status=200, body=None, headers=None):
    r = requests.Response()
    r.status_code = status
    r._content = json.dumps(body).encode()
    r.headers.update(headers or {})
    return r


def next_link(url):
    return {"Link": f'<{url}>; rel="next"'}


class FakeSession:
    """Returns queued responses in order; raises any queued exception."""

    def __init__(self, *items):
        self.items = list(items)
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        item = self.items.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def client(*items, key="FAKEKEY123"):
    session = FakeSession(*items)
    return MerakiClient(key, session=session, sleep=mock.Mock()), session


class GetTest(unittest.TestCase):
    def test_403_is_not_ok(self):
        c, _ = client(response(403, {"errors": ["no"]}))
        f = c.get("/organizations")
        self.assertTrue(not f.ok and f.http_status == 403)
        self.assertIsNone(f.data)

    def test_ok_request_shape(self):
        c, s = client(response(200, {"id": "1"}))
        f = c.get("/organizations/1", {"a": "b"})
        self.assertEqual(f.data, {"id": "1"})
        url, kwargs = s.calls[0]
        self.assertEqual(url, BASE + "/organizations/1")
        self.assertEqual(kwargs["params"], {"a": "b"})
        self.assertEqual(kwargs["timeout"], 30)

    def test_429_retries_then_succeeds(self):
        c, _ = client(response(429, headers={"Retry-After": "3"}), response(200, {}))
        f = c.get("/organizations")
        self.assertTrue(f.ok)
        c.sleep.assert_called_once_with(3)

    def test_429_gives_up_after_six_attempts(self):
        c, s = client(*[response(429) for _ in range(6)])
        f = c.get("/organizations")
        self.assertTrue(not f.ok and f.http_status == 429)
        self.assertEqual(len(s.calls), 6)

    def test_connection_error_is_not_ok(self):
        c, _ = client(requests.ConnectionError("down"))
        f = c.get("/organizations")
        self.assertTrue(not f.ok and f.http_status is None)

    def test_timeout_is_not_ok(self):
        c, _ = client(requests.Timeout("slow"))
        self.assertFalse(c.get("/organizations").ok)

    def test_non_json_200_is_not_ok(self):
        r = response(200)
        r._content = b"<html>"
        c, _ = client(r)
        f = c.get("/organizations")
        self.assertTrue(not f.ok and f.data is None)

    def test_key_not_in_error(self):
        c, _ = client(requests.ConnectionError("header FAKEKEY123 rejected"))
        f = c.get("/organizations")
        self.assertNotIn("FAKEKEY123", f.error)
        c, _ = client(response(401, {"errors": ["bad key FAKEKEY123"]}))
        self.assertNotIn("FAKEKEY123", c.get("/organizations").error)

    def test_key_not_in_repr(self):
        c, _ = client()
        self.assertNotIn("FAKEKEY123", repr(c))


class GetAllTest(unittest.TestCase):
    def test_empty_list_is_ok(self):
        c, _ = client(response(200, []))
        f = c.get_all("/organizations")
        self.assertTrue(f.ok and f.data == [])

    def test_follows_next_link(self):
        url = "https://n1.meraki.com/api/v1/things?startingAfter=1"
        c, s = client(response(200, [1], next_link(url)), response(200, [2]))
        f = c.get_all("/things", {"perPage": 1})
        self.assertEqual(f.data, [1, 2])
        self.assertEqual(s.calls[1][0], url)
        self.assertIsNone(s.calls[1][1]["params"])

    def test_second_page_500_fails_whole_fetch(self):
        c, _ = client(response(200, [1], next_link(BASE + "/things?p=2")), response(500))
        f = c.get_all("/things")
        self.assertTrue(not f.ok and f.data is None)
        self.assertEqual(f.http_status, 500)

    def test_non_list_page_is_not_ok(self):
        c, _ = client(response(200, {"id": 1}))
        f = c.get_all("/things")
        self.assertTrue(not f.ok and f.data is None)

    def test_repeated_next_link_is_not_ok(self):
        url = BASE + "/things?p=2"
        c, _ = client(response(200, [1], next_link(url)), response(200, [2], next_link(url)))
        f = c.get_all("/things")
        self.assertTrue(not f.ok and f.data is None)

    def test_key_not_sent_to_foreign_next_link(self):
        for url in ("https://evil.example/api", "http://api.meraki.com/api",
                    "https://evilmeraki.com/api", "https://evil.example\\@api.meraki.com/x",
                    "https://user@api.meraki.com/x", "https://api.meraki.com:8443/x"):
            with self.subTest(url=url):
                c, s = client(response(200, [1], next_link(url)))
                f = c.get_all("/things")
                self.assertTrue(not f.ok and f.data is None)
                self.assertEqual(len(s.calls), 1)


# Body shape reported for GET /networks/{id}/appliance/security/intrusion (HTTP 400) on an MX
# without the feature: github.com/spektrum-labs/Transformations/pull/679. Meraki's API reference
# documents only the 200 response for this endpoint.
UNSUPPORTED_BODY = {"errors": ["Intrusion detection is not supported by this network"]}


def redirect(location, status=308):
    return response(status, headers={"Location": location})


class ReasonTest(unittest.TestCase):
    def test_unsupported_feature_is_classified(self):
        c, _ = client(response(400, UNSUPPORTED_BODY))
        f = c.get("/networks/N_1/appliance/security/intrusion")
        self.assertEqual((f.ok, f.http_status, f.reason, f.error),
                         (False, 400, "unsupported", "HTTP 400"))

    def test_unlicensed_is_classified(self):
        for message in ("This feature is unlicensed", "Network is not licensed for this feature",
                        "This feature requires an Advanced Security license"):
            with self.subTest(message=message):
                c, _ = client(response(400, {"errors": [message]}))
                self.assertEqual(c.get("/x").reason, "unsupported")

    def test_other_400_is_not_classified(self):
        for body in ({"errors": ["VLANs are not enabled for this network"]}, {"errors": []},
                     {"errors": "nope"}, ["x"], None, {"errors": [{"a": 1}]}):
            with self.subTest(body=body):
                c, _ = client(response(400, body))
                self.assertEqual(c.get("/x").reason, "")

    def test_non_json_400_is_not_classified(self):
        r = response(400)
        r._content = b"not supported by this network"
        c, _ = client(r)
        self.assertEqual(c.get("/x").reason, "")

    def test_only_400_is_classified(self):
        for status in (403, 404, 500):
            with self.subTest(status=status):
                c, _ = client(response(status, UNSUPPORTED_BODY))
                self.assertEqual(c.get("/x").reason, "")

    def test_body_text_is_not_kept(self):
        c, _ = client(response(400, {"errors": ["FAKEKEY123 is not supported by this network"]}))
        self.assertNotIn("FAKEKEY123", repr(c.get("/x")))


class RedirectTest(unittest.TestCase):
    def test_redirects_are_not_followed_by_requests(self):
        c, s = client(response(200, {}))
        c.get("/x")
        self.assertIs(s.calls[0][1]["allow_redirects"], False)

    def test_follows_redirect_to_meraki_shard(self):
        target = "https://n123.meraki.com/api/v1/x?a=b"
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status):
                c, s = client(redirect(target, status), response(200, {"ok": 1}))
                f = c.get("/x", {"a": "b"})
                self.assertEqual(f.data, {"ok": 1})
                self.assertEqual(s.calls[1][0], target)
                self.assertIsNone(s.calls[1][1]["params"])
                self.assertIs(s.calls[1][1]["allow_redirects"], False)

    def test_relative_location(self):
        c, s = client(redirect("/api/v1/y"), response(200, {}))
        self.assertTrue(c.get("/x").ok)
        self.assertEqual(s.calls[1][0], "https://api.meraki.com/api/v1/y")

    def test_key_not_sent_to_foreign_redirect(self):
        for url in ("https://evil.example/api", "http://api.meraki.com/api", "//evil.example/api",
                    "https://evilmeraki.com/api", "https://evil.example\\.meraki.com/api",
                    "https://[bad/api", "https://evil.example\\@api.meraki.com/x",
                    "https://user@api.meraki.com/x", "https://api.meraki.com:8443/x"):
            with self.subTest(url=url):
                c, s = client(redirect(url))
                f = c.get("/x")
                self.assertTrue(not f.ok and f.data is None)
                self.assertEqual(len(s.calls), 1)

    def test_redirect_without_location(self):
        c, _ = client(response(302))
        self.assertFalse(c.get("/x").ok)

    def test_redirect_hops_are_bounded(self):
        c, s = client(*[redirect(f"https://n1.meraki.com/{i}") for i in range(10)])
        f = c.get("/x")
        self.assertFalse(f.ok)
        self.assertEqual(len(s.calls), 4)


class KeyValidationTest(unittest.TestCase):
    def test_invalid_keys_send_nothing_and_do_not_raise(self):
        for key in ("", "SECRETPART\nX", "SECRETPART’", "SECRETPART X", "SECRETPART\x00", None):
            with self.subTest(key=repr(key)):
                c, s = client(key=key)
                for f in (c.get("/x"), c.get_all("/x")):
                    self.assertTrue(not f.ok and f.data is None)
                    self.assertEqual(f.error, "API key is not printable ASCII")
                    self.assertNotIn("SECRETPART", repr(f))
                self.assertEqual(s.calls, [])


class RetryAfterTest(unittest.TestCase):
    def test_retry_after_is_capped(self):
        c, _ = client(response(429, headers={"Retry-After": "86400"}), response(200, {}))
        self.assertTrue(c.get("/x").ok)
        c.sleep.assert_called_once_with(60)


class ModelTest(unittest.TestCase):
    def test_row_id_stable(self):
        a = make_row_id("1", "N_1", "mx.ips")
        self.assertEqual(a, make_row_id("1", "N_1", "mx.ips"))
        self.assertNotEqual(a, make_row_id("1", "N_2", "mx.ips"))

    def test_row_id_field_boundaries(self):
        self.assertNotEqual(make_row_id("1", "23", "c"), make_row_id("12", "3", "c"))

    def test_status_values(self):
        self.assertEqual([s.value for s in Status],
                         ["Pass", "Fail", "Manual", "Not assessed", "Not applicable",
                          "Info", "Risk accepted"])

    def test_row_default_reason(self):
        row = Row("id", "Acme", "HQ", "mx", "mx.ips", "off", Status.FAIL)
        self.assertEqual(row.reason, "")

    def test_config_defaults(self):
        c = Config()
        self.assertEqual(
            (c.inactive_admin_days, c.idle_timeout_max, c.lockout_max, c.min_password_length,
             c.eos_warning_days, c.subscription_warning_days, c.min_supported_firmware),
            (90, 15, 5, 15, 365, 90, {}))
        self.assertIsNot(c.min_supported_firmware, Config().min_supported_firmware)


if __name__ == "__main__":
    unittest.main()
