import json
import os
from lifecycle_engine import LifecycleEngine
from mock_client import MockDirectoryClient
from okta_client import OktaDirectoryClient


def main():
    with open("rbac_policy.json") as f:
        policy_data = json.load(f)
    with open("hris_feed.json") as f:
        hris_events = json.load(f)

    okta_domain = os.getenv("OKTA_DOMAIN")
    okta_token = os.getenv("OKTA_API_TOKEN")

    if okta_domain and okta_token:
        client = OktaDirectoryClient(okta_domain, okta_token)
    else:
        client = MockDirectoryClient("mock_directory_state.json")

    engine = LifecycleEngine(policy_data, client)
    engine.process_events(hris_events)

    if hasattr(client, "save"):
        client.save()

    with open("audit_trail.json", "w") as f:
        json.dump(engine.audit_log, f, indent=2)


if __name__ == "__main__":
    main()
