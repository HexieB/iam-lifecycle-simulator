import json
import urllib.error
import urllib.request


class OktaDirectoryClient:
    """Live REST API adapter for Okta Universal Directory & Lifecycle endpoints."""

    def __init__(self, domain, api_token):
        self.base_url = f"https://{domain}/api/v1"
        self.headers = {
            "Authorization": f"SSWS {api_token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def _request(self, method, path, payload=None):
        data = json.dumps(payload).encode("utf-8") if payload else None
        req = urllib.request.Request(
            f"{self.base_url}{path}", data=data, headers=self.headers, method=method
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = resp.read().decode("utf-8")
            return json.loads(body) if body else {}

    def get_user_state(self, email):
        try:
            user = self._request("GET", f"/users/{email}")
            groups = self._request("GET", f"/users/{user['id']}/groups")
            return {
                "id": user["id"],
                "status": user["status"],
                "okta_groups": [g["profile"]["name"] for g in groups],
                "group_map": {g["profile"]["name"]: g["id"] for g in groups},
            }
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise

    def create_user(self, event):
        payload = {
            "profile": {
                "firstName": event["email"].split(".")[0].title(),
                "lastName": event["email"].split(".")[1].split("@")[0].title(),
                "email": event["email"],
                "login": event["email"],
                "department": event["department"],
                "title": event["title"],
            }
        }
        return self._request("POST", "/users?activate=true", payload)

    def add_to_group(self, user_id, group_id):
        self._request("PUT", f"/groups/{group_id}/users/{user_id}")

    def remove_from_group(self, user_id, group_id):
        self._request("DELETE", f"/groups/{group_id}/users/{user_id}")

    def suspend_and_revoke(self, user_id):
        self._request("DELETE", f"/users/{user_id}/sessions?oauthTokens=true")
        self._request("POST", f"/users/{user_id}/lifecycle/suspend")
