import unittest

from internet_system.quno import catalog
from internet_system.quno.x402 import X402Error
from tests.quno_helpers import catalog_doc, tools
from tests.helpers import SimCase


class ParseTests(SimCase):
    def setUp(self):
        super().setUp()
        self.t = tools()
        self.by = {t.path: t for t in self.t}

    def test_free_routes_dropped(self):
        for p in ("/health", "/v1/catalog", "/v1/activity", "/v1/activity/buyers"):
            self.assertNotIn(p, self.by)

    def test_concrete_route_covered_by_template_dropped(self):
        self.assertNotIn("/v1/weather/zip/02740", self.by)
        self.assertIn("/v1/weather/zip/{zip}", self.by)

    def test_prices(self):
        self.assertEqual(self.by["/v1/weather/zip/{zip}"].price, 4000)
        self.assertEqual(self.by["/v1/nasa/donki"].price, 5000)
        self.assertEqual(self.by["/v1/snapshot/latest"].price, 10000)
        self.assertEqual(self.by["/v1/token/base/{address}/risk"].price, 5000)

    def test_names(self):
        self.assertEqual(self.by["/v1/weather/zip/{zip}"].name, "weather.zip")
        self.assertEqual(self.by["/v1/weather/point/{lat},{lon}"].name, "weather.point")
        self.assertEqual(self.by["/v1/token/base/{address}/risk"].name, "token.base.risk")
        self.assertEqual(self.by["/v1/x402/market/top"].name, "x402.market.top")

    def test_path_params(self):
        self.assertEqual(self.by["/v1/weather/zip/{zip}"].path_params, ("zip",))
        self.assertEqual(self.by["/v1/weather/point/{lat},{lon}"].path_params, ("lat,lon",))
        self.assertEqual(self.by["/v1/nasa/donki"].path_params, ())

    def test_sorted_and_all_get(self):
        self.assertEqual([t.path for t in self.t], sorted(t.path for t in self.t))
        self.assertTrue(all(t.method == "GET" for t in self.t))

    def test_pattern(self):
        p = self.by["/v1/weather/zip/{zip}"].pattern()
        self.assertTrue(p.match("/v1/weather/zip/02740"))
        self.assertFalse(p.match("/v1/weather/zip/02740/x"))

    def test_bad_catalogs(self):
        for bad in ({}, {"routes": "x"}, []):
            with self.assertRaises(X402Error):
                catalog.parse_catalog(bad)
        with self.assertRaises(X402Error):
            catalog.parse_catalog_json(b"not json")

    def test_skips_malformed_rows(self):
        doc = {"routes": [{"method": "GET", "path": "/a", "price": "$0.001"}, {"method": "POST", "path": "/b", "price": "$1"},
                          {"path": "/c"}, "junk", {"method": "GET", "path": "/d", "price": 5}]}
        self.assertEqual([t.path for t in catalog.parse_catalog(doc)], ["/a"])

    def test_catalog_pay_to_placeholder_only(self):
        self.assertEqual(catalog_doc()["payment"]["pay_to"], "0x" + "22" * 20)


class ExtractTests(SimCase):
    def test_zip(self):
        self.assertEqual(catalog.extract_params("weather for 94103 please"), {"zip": "94103"})

    def test_coords(self):
        self.assertEqual(catalog.extract_params("forecast at 38.72, -9.14")["lat,lon"], "38.72,-9.14")

    def test_address(self):
        a = "0x" + "ab" * 20
        self.assertEqual(catalog.extract_params("check %s" % a)["address"], a)

    def test_city(self):
        self.assertEqual(catalog.extract_params("weather in Boston")["zip"], "02108")
        self.assertEqual(catalog.extract_params("weather in Lisbon")["lat,lon"], "38.72,-9.14")

    def test_explicit_beats_city(self):
        self.assertEqual(catalog.extract_params("Boston 12345")["zip"], "12345")

    def test_nothing(self):
        self.assertEqual(catalog.extract_params("hello"), {})


class MatchTests(SimCase):
    def setUp(self):
        super().setUp()
        self.t = tools()

    def top(self, need, **kw):
        return catalog.match_need(need, self.t, kw or None)

    def test_weather_by_zip(self):
        m = self.top("weather for 02740")[0]
        self.assertEqual(m.tool.path, "/v1/weather/zip/{zip}")
        self.assertEqual(m.url_path, "/v1/weather/zip/02740")

    def test_weather_by_city(self):
        self.assertEqual(self.top("forecast in Boston")[0].url_path, "/v1/weather/zip/02108")

    def test_weather_by_point(self):
        m = self.top("weather at 38.72,-9.14")[0]
        self.assertEqual(m.tool.path, "/v1/weather/point/{lat},{lon}")
        self.assertEqual(m.url_path, "/v1/weather/point/38.72,-9.14")

    def test_token_risk(self):
        a = "0x" + "ab" * 20
        m = self.top("is %s a honeypot or rug pull" % a)[0]
        self.assertEqual(m.tool.name, "token.base.risk")
        self.assertEqual(m.url_path, "/v1/token/base/%s/risk" % a)

    def test_space_weather(self):
        self.assertEqual(self.top("solar flare and cme notifications")[0].tool.path, "/v1/nasa/donki")

    def test_cubesats(self):
        self.assertEqual(self.top("which cubesats are in orbit")[0].tool.path, "/v1/satnogs/cubesats")

    def test_github(self):
        self.assertEqual(self.top("github repo stats")[0].tool.path, "/v1/github/mine")

    def test_market(self):
        self.assertIn(self.top("what do bots buy on x402")[0].tool.path,
                      ("/v1/x402/market/summary", "/v1/x402/market/top"))

    def test_missing_param_reported(self):
        m = self.top("weather forecast")[0]
        self.assertTrue(m.missing)
        self.assertIsNone(m.url_path)

    def test_explicit_param(self):
        m = self.top("weather forecast", zip="10001")[0]
        self.assertEqual(m.url_path, "/v1/weather/zip/10001")

    def test_no_match(self):
        self.assertEqual(self.top("zzzz qqqq"), [])

    def test_unsafe_param_rejected(self):
        m = self.top("weather", zip="1/../../admin")[0]
        with self.assertRaises(X402Error):
            m.url_path

    def test_ties_prefer_cheaper(self):
        ms = self.top("market")
        prices = [m.tool.price for m in ms if m.score == ms[0].score]
        self.assertEqual(prices, sorted(prices))

    def test_empty_tool_list(self):
        self.assertEqual(catalog.match_need("weather", []), [])


if __name__ == "__main__":
    unittest.main()
