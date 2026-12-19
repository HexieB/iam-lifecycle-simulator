from datetime import datetime, timedelta, timezone


class LifecycleEngine:
    """Processes HRIS Joiner/Mover/Leaver events and JIT elevation requests."""

    def __init__(self, policy, client):
        self.policy = policy
        self.client = client
        self.audit_log = []

    def _log_audit(self, action, email, details):
        entry = {
            "logged_at": datetime.now(timezone.utc).isoformat(),
            "action": action,
            "target_user": email,
            "details": details,
        }
        self.audit_log.append(entry)
        print(f"[AUDIT] {action} -> {email}: {details}")

    def process_events(self, events):
        for event in events:
            email = event["email"]
            etype = event["event_type"]
            current_state = self.client.get_user_state(email)

            if etype == "JOINER":
                self._handle_joiner(event, current_state)
            elif etype == "MOVER":
                self._handle_mover(event, current_state)
            elif etype == "LEAVER":
                self._handle_leaver(event, current_state)
            elif etype == "JIT_REQUEST":
                self._handle_jit(event, current_state)

    def _handle_joiner(self, event, current_state):
        if current_state:
            return
        email = event["email"]
        role_key = f"{event['department']}:{event['title']}"
        target = self.policy["role_mappings"].get(role_key, {})
        desired_okta = sorted(
            set(self.policy["birthright_okta_groups"] + target.get("okta_groups", []))
        )
        desired_google = sorted(set(target.get("google_groups", [])))

        new_state = {
            "id": f"usr-{event['worker_id'].lower()}",
            "status": "ACTIVE",
            "okta_groups": desired_okta,
            "google_ou": target.get("google_ou", "/Employees/Unassigned"),
            "google_groups": desired_google,
            "active_sessions": 1,
            "oauth_tokens": ["Google-Workspace"],
        }
        self.client.upsert_user(email, new_state)
        self._log_audit(
            "PROVISION_JOINER",
            email,
            f"Created account & assigned Okta groups {desired_okta} | OU {new_state['google_ou']}",
        )

    def _handle_mover(self, event, current_state):
        if not current_state:
            return
        email = event["email"]
        role_key = f"{event['department']}:{event['title']}"
        target = self.policy["role_mappings"].get(role_key, {})
        desired_okta = set(
            self.policy["birthright_okta_groups"] + target.get("okta_groups", [])
        )
        existing_okta = set(current_state["okta_groups"])

        to_add = sorted(desired_okta - existing_okta)
        to_remove = sorted(existing_okta - desired_okta)

        current_state["okta_groups"] = sorted(desired_okta)
        current_state["google_ou"] = target.get("google_ou")
        current_state["google_groups"] = sorted(set(target.get("google_groups", [])))
        self.client.upsert_user(email, current_state)
        self._log_audit(
            "RECONCILE_MOVER",
            email,
            f"Added {to_add} | Revoked stale access {to_remove} | Moved OU to {current_state['google_ou']}",
        )

    def _handle_leaver(self, event, current_state):
        if not current_state:
            return
        email = event["email"]
        revoked_groups = current_state["okta_groups"]
        revoked_tokens = current_state["oauth_tokens"]

        current_state["status"] = "SUSPENDED"
        current_state["okta_groups"] = []
        current_state["google_groups"] = []
        current_state["google_ou"] = "/Suspended/Leavers"
        current_state["active_sessions"] = 0
        current_state["oauth_tokens"] = []
        self.client.upsert_user(email, current_state)
        self._log_audit(
            "DEPROVISION_LEAVER",
            email,
            f"Suspended account, killed sessions, revoked tokens {revoked_tokens}, stripped groups {revoked_groups}",
        )

    def _handle_jit(self, event, current_state):
        if not current_state:
            return
        email = event["email"]
        role = event["requested_role"]
        jit_rule = self.policy["jit_elevated_roles"].get(role)

        if not jit_rule or not event.get("approved_by"):
            self._log_audit("JIT_DENIED", email, f"Missing policy or approval for {role}")
            return

        ttl = min(event["ttl_hours"], jit_rule["max_ttl_hours"])
        expires_at = (
            datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
            + timedelta(hours=ttl)
        ).isoformat()
        current_state["okta_groups"].append(role)
        self.client.upsert_user(email, current_state)
        self._log_audit(
            "JIT_GRANTED",
            email,
            f"Granted {role} (Ticket {event['ticket_id']}, Approved by {event['approved_by']}, Expires {expires_at}, Session Recording: {jit_rule['session_recording']})",
        )
