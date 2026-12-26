from __future__ import annotations

import copy
import unittest
from managers.sr_review import revalidate as MOD
from managers.sr_review.sources import REST, STAT

CHECK = MOD.check

PREFIX = "192.0.2.0/24"
START = "192.0.2.0"
END = "192.0.2.255"
ASN = 64500
ORG = "ORG-TEST-RIPE"
URL_OVERVIEW = (
    f"{STAT}prefix-overview/data.json?resource=" + PREFIX
)
URL_RPKI = (
    f"{STAT}rpki-validation/data.json"
    f"?resource=AS{ASN}&prefix={PREFIX}"
)
URL_AUTNUM = f"{REST}ripe/aut-num/AS{ASN}.json"
URL_ORG = f"{REST}ripe/organisation/{ORG}.json"
URL_INETNUM = (
    f"{REST}ripe/inetnum/{START}%20-%20{END}.json"
)
EXPECTED_URLS = [URL_OVERVIEW, URL_RPKI, URL_AUTNUM, URL_ORG, URL_INETNUM]


def ripe(obj_type, pk_name, pk_value, attrs):
    entries = [{"name": pk_name, "value": pk_value}]
    entries.extend({"name": name, "value": value} for name, value in attrs)
    return {
        "objects": {
            "object": [
                {
                    "type": obj_type,
                    "source": {"id": "ripe"},
                    "primary-key": {
                        "attribute": [{"name": pk_name, "value": pk_value}]
                    },
                    "attributes": {"attribute": entries},
                }
            ]
        }
    }


def fixture_responses():
    return {
        URL_OVERVIEW: {
            "status": "ok",
            "data": {
                "resource": PREFIX,
                "announced": True,
                "asns": [{"asn": ASN, "holder": "TEST-NET"}],
            },
        },
        URL_RPKI: {
            "status": "ok",
            "data": {
                "resource": f"AS{ASN}",
                "prefix": PREFIX,
                "status": "valid",
                "validating_roas": [
                    {
                        "origin": f"AS{ASN}",
                        "prefix": PREFIX,
                        "max_length": 24,
                        "validity": "valid",
                    }
                ],
            },
        },
        URL_AUTNUM: ripe("aut-num", "aut-num", f"AS{ASN}", [("org", ORG)]),
        URL_ORG: ripe("organisation", "organisation", ORG, [("country", "RU")]),
        URL_INETNUM: ripe(
            "inetnum",
            "inetnum",
            f"{START} - {END}",
            [("country", "RU"), ("org", ORG), ("status", "ASSIGNED PA")],
        ),
    }


def make_fetch(responses=None, calls=None):
    data = responses if responses is not None else fixture_responses()

    def fetch(url):
        if calls is not None:
            calls.append(url)
        return data[url]

    return fetch


def run_valid(mutator=None, calls=None, prefix=PREFIX, asn=ASN, org=ORG):
    responses = copy.deepcopy(fixture_responses())
    if mutator is not None:
        mutator(responses)
    return CHECK(prefix, asn, org, make_fetch(responses, calls))


class RevalidateTests(unittest.TestCase):
    def test_valid_flow_returns_ok_and_exact_url_order(self):
        calls = []
        assert run_valid(calls=calls) == "ok"
        assert calls == EXPECTED_URLS
        assert URL_INETNUM.endswith(
            "192.0.2.0%20-%20192.0.2.255.json"
        )

    def test_prefix_overview_rejections_short_circuit(self):
        calls = []
        result = run_valid(
            lambda r: r[URL_OVERVIEW]["data"].update({"announced": False}),
            calls,
        )
        assert result == "not_announced"
        assert calls == EXPECTED_URLS[:1]

        calls = []
        result = run_valid(
            lambda r: r[URL_OVERVIEW]["data"].update({"asns": []}),
            calls,
        )
        assert result == "no_origin"
        assert calls == EXPECTED_URLS[:1]

        calls = []
        result = run_valid(
            lambda r: r[URL_OVERVIEW]["data"].update(
                {"asns": [{"asn": ASN}, {"asn": 64501}]}
            ),
            calls,
        )
        assert result == "multiple_origins"
        assert calls == EXPECTED_URLS[:1]

        calls = []
        result = run_valid(
            lambda r: r[URL_OVERVIEW]["data"].update(
                {"asns": [{"asn": ASN}, {"asn": ASN}]}
            ),
            calls,
        )
        assert result == "multiple_origins"
        assert calls == EXPECTED_URLS[:1]

        calls = []
        result = run_valid(
            lambda r: r[URL_OVERVIEW]["data"].update(
                {"asns": [{"asn": 64501}]}
            ),
            calls,
        )
        assert result == "asn_mismatch"
        assert calls == EXPECTED_URLS[:1]

    def test_rpki_rejections_short_circuit(self):
        for status, expected in (
            ("invalid", "rpki_invalid"),
            ("unknown", "rpki_unknown"),
            ("stale", "rpki_not_valid"),
        ):
            calls = []
            result = run_valid(
                lambda r, value=status: r[URL_RPKI]["data"].update(
                    {"status": value}
                ),
                calls,
            )
            assert result == expected
            assert calls == EXPECTED_URLS[:2]

    def test_ripe_semantic_rejections(self):
        calls = []
        result = run_valid(
            lambda r: r[URL_AUTNUM]["objects"]["object"][0]["attributes"][
                "attribute"
            ][1].update({"value": "ORG-OTHER-RIPE"}),
            calls,
        )
        assert result == "org_mismatch"
        assert calls == EXPECTED_URLS[:3]

        calls = []
        result = run_valid(
            lambda r: r[URL_ORG]["objects"]["object"][0]["attributes"][
                "attribute"
            ][1].update({"value": "US"}),
            calls,
        )
        assert result == "country_not_ru"
        assert calls == EXPECTED_URLS[:4]

        calls = []
        result = run_valid(
            lambda r: r[URL_INETNUM]["objects"]["object"][0]["attributes"][
                "attribute"
            ][1].update({"value": "DE"}),
            calls,
        )
        assert result == "country_not_ru"
        assert calls == EXPECTED_URLS

        calls = []
        result = run_valid(
            lambda r: r[URL_INETNUM]["objects"]["object"][0]["attributes"][
                "attribute"
            ][2].update({"value": "ORG-OTHER-RIPE"}),
            calls,
        )
        assert result == "org_mismatch"
        assert calls == EXPECTED_URLS

        for status, expected in (
            ("ALLOCATED PA", "status_not_allowed"),
            ("assigned pa", "status_not_allowed"),
            ("ASSIGNED PA", "ok"),
            ("ASSIGNED PI", "ok"),
        ):
            calls = []
            result = run_valid(
                lambda r, value=status: r[URL_INETNUM]["objects"]["object"][0][
                    "attributes"
                ]["attribute"][3].update({"value": value}),
                calls,
            )
            assert result == expected
            assert calls == EXPECTED_URLS

    def test_missing_org_country_or_status_rejected(self):
        def drop(name, url):
            def mutate(responses):
                attrs = responses[url]["objects"]["object"][0]["attributes"]
                attrs["attribute"] = [
                    item for item in attrs["attribute"] if item["name"] != name
                ]
            return mutate

        assert run_valid(drop("org", URL_AUTNUM)) == "org_mismatch"
        assert run_valid(drop("country", URL_ORG)) == "country_not_ru"
        assert run_valid(drop("country", URL_INETNUM)) == "country_not_ru"
        assert run_valid(drop("org", URL_INETNUM)) == "org_mismatch"
        assert run_valid(drop("status", URL_INETNUM)) == "status_not_allowed"

    def test_object_substitution_raises_value_error(self):
        def set_overview_resource(r):
            r[URL_OVERVIEW]["data"]["resource"] = "198.51.100.0/24"

        def set_rpki_resource(r):
            r[URL_RPKI]["data"]["resource"] = "AS64501"

        def set_rpki_prefix(r):
            r[URL_RPKI]["data"]["prefix"] = "198.51.100.0/24"

        def set_autnum_pk(r):
            obj = r[URL_AUTNUM]["objects"]["object"][0]
            obj["primary-key"]["attribute"][0]["value"] = "AS64501"

        def set_autnum_attr(r):
            obj = r[URL_AUTNUM]["objects"]["object"][0]
            obj["attributes"]["attribute"][0]["value"] = "AS64501"

        def set_autnum_type(r):
            r[URL_AUTNUM]["objects"]["object"][0]["type"] = "person"

        def set_org_pk(r):
            obj = r[URL_ORG]["objects"]["object"][0]
            obj["primary-key"]["attribute"][0]["value"] = "ORG-OTHER-RIPE"

        def set_inetnum_pk(r):
            obj = r[URL_INETNUM]["objects"]["object"][0]
            obj["primary-key"]["attribute"][0]["value"] = (
                "198.51.100.0 - 198.51.100.255"
            )

        def set_inetnum_attr(r):
            obj = r[URL_INETNUM]["objects"]["object"][0]
            obj["attributes"]["attribute"][0]["value"] = (
                "198.51.100.0 - 198.51.100.255"
            )

        for mutate in (
            set_overview_resource,
            set_rpki_resource,
            set_rpki_prefix,
            set_autnum_pk,
            set_autnum_attr,
            set_autnum_type,
            set_org_pk,
            set_inetnum_pk,
            set_inetnum_attr,
        ):
            with self.assertRaises(ValueError):
                run_valid(mutate)

    def test_malformed_responses_raise_value_error(self):
        def overview_data(r):
            return r[URL_OVERVIEW]["data"]

        def rpki_data(r):
            return r[URL_RPKI]["data"]

        mutations = [
            lambda r: r[URL_OVERVIEW].pop("status"),
            lambda r: r[URL_OVERVIEW].update({"status": "error"}),
            lambda r: r[URL_OVERVIEW].update({"data": []}),
            lambda r: overview_data(r).update({"announced": 1}),
            lambda r: overview_data(r).update({"asns": {}}),
            lambda r: overview_data(r).update({"asns": [{"asn": "64500"}]}),
            lambda r: overview_data(r).update({"asns": [{"asn": True}]}),
            lambda r: overview_data(r).update({"asns": ["64500"]}),
            lambda r: r[URL_RPKI].update({"data": None}),
            lambda r: rpki_data(r).pop("status"),
            lambda r: rpki_data(r).update({"status": 1}),
            lambda r: r[URL_AUTNUM].pop("objects"),
            lambda r: r[URL_AUTNUM]["objects"].update({"object": []}),
            lambda r: r[URL_AUTNUM]["objects"].update({"object": {}}),
            lambda r: r[URL_ORG]["objects"]["object"][0]["primary-key"].pop(
                "attribute"
            ),
            lambda r: r[URL_INETNUM]["objects"]["object"][0]["attributes"].update(
                {"attribute": []}
            ),
            lambda r: r[URL_INETNUM]["objects"]["object"][0]["attributes"][
                "attribute"
            ][1].update({"value": 123}),
            lambda r: r[URL_INETNUM]["objects"]["object"][0]["attributes"][
                "attribute"
            ].append("bad"),
        ]
        for mutate in mutations:
            with self.assertRaises(ValueError):
                run_valid(mutate)

        responses = copy.deepcopy(fixture_responses())
        responses[URL_OVERVIEW] = []
        with self.assertRaises(ValueError):
            CHECK(PREFIX, ASN, ORG, make_fetch(responses))

    def test_duplicate_semantic_attributes_rejected(self):
        def add_attr(url, item):
            def mutate(r):
                r[url]["objects"]["object"][0]["attributes"]["attribute"].append(
                    item
                )
            return mutate

        assert run_valid(
            add_attr(URL_INETNUM, {"name": "country", "value": "DE"})
        ) == "country_not_ru"
        assert run_valid(
            add_attr(URL_INETNUM, {"name": "org", "value": "ORG-OTHER-RIPE"})
        ) == "org_mismatch"
        assert run_valid(
            add_attr(URL_INETNUM, {"name": "status", "value": "ALLOCATED PA"})
        ) == "status_not_allowed"

    def test_numeric_resource_and_exact_roa(self):
        responses = fixture_responses()
        data = responses[URL_RPKI]["data"]
        data["resource"] = str(ASN)
        rows = data["validating_roas"]
        rows[0]["origin"] = str(ASN)
        assert CHECK(PREFIX, ASN, ORG, make_fetch(responses)) == "ok"
        rows[0]["max_length"] = 25
        assert CHECK(PREFIX, ASN, ORG, make_fetch(responses)) == "rpki_mismatch"
        rows.append(rows[0].copy())
        assert CHECK(PREFIX, ASN, ORG, make_fetch(responses)) == "rpki_ambiguous"

    def test_invalid_inputs_raise_before_fetch(self):
        calls = []

        def fetch(url):
            calls.append(url)
            return {}

        for bad_prefix in (
            "192.0.2.0/25",
            "192.0.2.0/23",
            "192.0.2.1/24",
            "192.0.2.0",
            " 192.0.2.0/24",
            "192.0.2.0/24\n",
            "192.0.2.0/255",
        ):
            with self.assertRaises(ValueError):
                CHECK(bad_prefix, ASN, ORG, fetch)
        for bad_prefix in (None, 123, [PREFIX]):
            with self.assertRaises(TypeError):
                CHECK(bad_prefix, ASN, ORG, fetch)
        for bad_asn in (0, -1, 4294967296):
            with self.assertRaises(ValueError):
                CHECK(PREFIX, bad_asn, ORG, fetch)
        for bad_asn in (True, "64500", 64500.0, None):
            with self.assertRaises(TypeError):
                CHECK(PREFIX, bad_asn, ORG, fetch)
        for bad_org in (
            "",
            "ORG-TEST",
            "org-test-ripe",
            "ORG-TEST-RIPE ",
            "ORG-TEST-RIPE/x",
            "ORG--RIPE",
            "ORG-TEST-RIPE\n",
        ):
            with self.assertRaises(ValueError):
                CHECK(PREFIX, ASN, bad_org, fetch)
        for bad_org in (None, 123):
            with self.assertRaises(TypeError):
                CHECK(PREFIX, ASN, bad_org, fetch)
        with self.assertRaises(TypeError):
            CHECK(PREFIX, ASN, ORG, None)
        assert calls == []

    def test_fetch_exceptions_propagate_unchanged(self):
        class NetworkFailure(Exception):
            pass

        calls = []

        def fail_first(url):
            calls.append(url)
            raise NetworkFailure("upstream unavailable")

        with self.assertRaises(NetworkFailure) as caught:
            CHECK(PREFIX, ASN, ORG, fail_first)
        assert str(caught.exception) == "upstream unavailable"
        assert calls == [URL_OVERVIEW]

        responses = fixture_responses()
        calls = []

        def fail_org(url):
            calls.append(url)
            if url == URL_ORG:
                raise TimeoutError("timeout")
            return responses[url]

        with self.assertRaises(TimeoutError):
            CHECK(PREFIX, ASN, ORG, fail_org)
        assert calls == EXPECTED_URLS[:4]
