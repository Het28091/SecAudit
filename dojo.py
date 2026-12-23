"""The only outbound client. Fixed origin, no ambient credentials or redirects."""
import json
from datetime import datetime, timezone

import requests
from urllib3.exceptions import NewConnectionError


class DojoError(Exception):
    pass


class Rejected(DojoError):
    """The service explicitly declined a request."""


class NotConnected(DojoError):
    """The HTTP connection was never established."""


class Dojo:
    def __init__(self, token, origin="http://nginx:8080"):
        self.origin = origin + "/api/v2/"
        self.token = token

    def request(self, method, path, **kwargs):
        try:
            with requests.Session() as client:
                client.trust_env = False
                with client.request(method, self.origin + path, headers={
                    "Authorization": "Token " + self.token, "Accept": "application/json"
                }, timeout=(3, 300 if path == "import-scan/" else 30), stream=True, allow_redirects=False, **kwargs) as response:
                    if response.status_code in (400, 401, 403, 404, 405, 422, 429):
                        raise Rejected
                    if response.status_code not in (200, 201):
                        raise DojoError
                    data = bytearray()
                    for block in response.iter_content(16384):
                        data.extend(block)
                        if len(data) > 4_000_000:
                            raise DojoError
                    result = json.loads(data)
                    if not isinstance(result, dict):
                        raise DojoError
                    return result
        except requests.ConnectionError as exc:
            if isinstance(exc, requests.ConnectTimeout) or (
                    exc.args and isinstance(getattr(exc.args[0], "reason", None), NewConnectionError)):
                raise NotConnected from exc
            raise DojoError from exc
        except (requests.RequestException, ValueError, RecursionError) as exc:
            raise DojoError from exc

    def project_product(self):
        products = self.request("GET", "products/", params={"limit": 2})
        rows = products.get("results")
        if (products.get("count") != 1 or not isinstance(rows, list) or len(rows) != 1
                or not isinstance(rows[0], dict) or type(rows[0].get("id")) is not int):
            raise Rejected
        return rows[0]["id"]

    def find_engagement(self, product, name):
        matches = [item["id"] for item in self.pages("engagements/", {"product": product, "name": name})
                   if item.get("product") == product and item.get("name") == name]
        if len(matches) > 1:
            raise DojoError
        return matches[0] if matches else None

    def create_engagement(self, product, name):
        today = datetime.now(timezone.utc).date().isoformat()
        item = self.request("POST", "engagements/", json={
            "name": name, "product": product, "target_start": today, "target_end": today,
            "status": "In Progress", "engagement_type": "Interactive",
            "deduplication_on_engagement": True})
        if (item.get("product") != product or item.get("name") != name
                or type(item.get("id")) is not int or item["id"] <= 0):
            raise DojoError
        return item["id"]

    def pages(self, path, query):
        seen, total = set(), None
        while total is None or len(seen) < total:
            page = self.request("GET", path, params={**query, "limit": 100, "offset": len(seen)})
            rows, count = page.get("results"), page.get("count")
            if (type(count) is not int or count < 0 or not isinstance(rows, list)
                    or total not in (None, count) or len(rows) + len(seen) > count
                    or (not rows and count > len(seen))):
                raise DojoError
            total = count
            for row in rows:
                if not isinstance(row, dict) or type(row.get("id")) is not int or row["id"] in seen:
                    raise DojoError
                seen.add(row["id"])
                yield row

    def send(self, engagement, payload, *, scan_type="Nmap Scan", extension="xml", attempt=None):
        destination = {"engagement": str(engagement)}
        if attempt:
            destination["test_title"] = attempt
        endpoint = "import-scan/"
        result = self.request("POST", endpoint, data={
            "scan_type": scan_type, **destination,
            "verified": "false", "active": "true", "close_old_findings": "false",
            "close_old_findings_asset_scope": "false",
            "close_old_findings_product_scope": "false", "auto_create_context": "false",
        }, files={"file": ("report." + extension, payload, "application/" + extension)})
        identifier = result.get("test_id", result.get("test"))
        if type(identifier) is not int or identifier <= 0:
            raise DojoError
        return identifier

    def check_test(self, identifier, engagement):
        test = self.request("GET", f"tests/{identifier}/")
        if test.get("engagement") != engagement or test.get("id") != identifier:
            raise DojoError

    def read(self, identifier, engagement):
        self.check_test(identifier, engagement)
        result = self.request("GET", "findings/", params={"test": identifier, "limit": 50})
        rows, count = result.get("results"), result.get("count")
        if not isinstance(rows, list) or type(count) is not int or count < len(rows):
            raise DojoError
        items = []
        for row in rows:
            if (not isinstance(row, dict) or row.get("test") != identifier
                    or type(row.get("id")) is not int):
                raise DojoError
            severity = row.get("severity")
            items.append({"id": row["id"], "review": "Needs review",
                          "severity": severity if severity in (
                              "Critical", "High", "Medium", "Low", "Info") else "Unknown"})
        return {"findings": items, "total": count, "truncated": count > len(items)}
