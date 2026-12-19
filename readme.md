# IAM Lifecycle & JIT Access Simulator

A lightweight Python proof-of-concept demonstrating automated **Joiner / Mover / Leaver (JML)** identity lifecycle management, **Policy-as-Code RBAC reconciliation**, **Just-In-Time (JIT) privileged access elevation**, and **SOX/ISO 27001 audit logging** across an HRIS -> IdP (Okta) -> Cloud Workspace (Google Workspace) architecture.

## Key Security & Automation Patterns Demonstrated
* **Policy-as-Code (`rbac_policy.json`):** Separates role-to-group and Organizational Unit (OU) mappings from core engine logic.
* **Diff-Based Mover Reconciliation:** Computes set differences (`current_access - desired_access`) during department transfers to automatically strip legacy permissions and prevent privilege creep / Segregation of Duties (SoD) conflicts.
* **Zero-Touch Leaver Kill-Switch:** Suspends accounts, revokes active IdP sessions, clears downstream OAuth tokens, strips group memberships, and isolates accounts into a `/Suspended/Leavers` OU for retention/legal hold.
* **Time-Bound JIT Elevation:** Enforces ticket IDs, manager approval, and strict Time-To-Live (TTL) windows for high-privilege admin roles with session-recording flags.
* **Immutable Audit Trail (`audit_trail.json`):** Emits structured JSON audit logs for every provisioning, reconciliation, revocation, and JIT event.

## Quickstart
```bash
python3 main.py
```

By default, `main.py` runs in offline simulation mode using `mock_directory_state.json` and outputs `audit_trail.json` and `mock_directory_post_sync.json`. To run against a live Okta sandbox tenant, set `OKTA_DOMAIN` and `OKTA_API_TOKEN` environment variables.


