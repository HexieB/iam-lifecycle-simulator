import json


class MockDirectoryClient:
    """Local JSON-backed directory adapter for offline testing and simulation."""

    def __init__(self, state_file="mock_directory_state.json", output_file="mock_directory_post_sync.json"):
        self.state_file = state_file
        self.output_file = output_file
        with open(state_file) as f:
            self._store = json.load(f)

    def get_user_state(self, email):
        user = self._store.get(email)
        return json.loads(json.dumps(user)) if user else None

    def upsert_user(self, email, state):
        self._store[email] = state

    def save(self):
        with open(self.output_file, "w") as f:
            json.dump(self._store, f, indent=2)
