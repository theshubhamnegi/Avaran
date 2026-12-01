"""Unit tests for In-Memory Ephemeral Session Vault."""

import threading
import time

from privacy_core.sanitization.vault import EphemeralSessionVault


def test_vault_store_and_lookup():
    vault = EphemeralSessionVault(ttl_seconds=60)
    sid = "sess_001"

    vault.store_mapping(sid, "Alice Smith", "David Miller", "PERSON")
    vault.store_mapping(sid, "alice@work.com", "david@example.net", "EMAIL_ADDRESS")

    # Forward lookup
    assert vault.get_dummy(sid, "Alice Smith") == "David Miller"
    assert vault.get_dummy(sid, "alice@work.com") == "david@example.net"
    assert vault.get_dummy(sid, "NonExistent") is None

    # Reverse lookup
    assert vault.get_original(sid, "David Miller") == "Alice Smith"
    assert vault.get_original(sid, "david@example.net") == "alice@work.com"
    assert vault.get_original(sid, "NonExistent") is None

    # Full maps
    rev_map = vault.get_session_mappings(sid)
    assert rev_map["David Miller"] == "Alice Smith"
    assert rev_map["david@example.net"] == "alice@work.com"

    fwd_map = vault.get_forward_mappings(sid)
    assert fwd_map["Alice Smith"] == "David Miller"


def test_vault_session_isolation():
    vault = EphemeralSessionVault(ttl_seconds=60)
    vault.store_mapping("sess_A", "John", "Fake_1", "PERSON")
    vault.store_mapping("sess_B", "John", "Fake_2", "PERSON")

    # Each session has isolated mappings
    assert vault.get_dummy("sess_A", "John") == "Fake_1"
    assert vault.get_dummy("sess_B", "John") == "Fake_2"
    assert vault.active_sessions_count() == 2


def test_vault_clear_session():
    vault = EphemeralSessionVault(ttl_seconds=60)
    vault.store_mapping("sess_X", "secret", "dummy", "SECRET")
    assert vault.active_sessions_count() == 1

    vault.clear_session("sess_X")
    assert vault.active_sessions_count() == 0
    assert vault.get_dummy("sess_X", "secret") is None


def test_vault_ttl_expiration():
    # Vault with 0.1 second TTL
    vault = EphemeralSessionVault(ttl_seconds=0.1)
    vault.store_mapping("sess_temp", "Target", "Replacement", "PERSON")
    assert vault.get_dummy("sess_temp", "Target") == "Replacement"

    # Sleep past expiration window
    time.sleep(0.15)

    # After expiry, session should be purged and return None
    assert vault.get_dummy("sess_temp", "Target") is None
    assert vault.get_original("sess_temp", "Replacement") is None
    assert vault.active_sessions_count() == 0


def test_vault_thread_safety():
    vault = EphemeralSessionVault(ttl_seconds=60)
    num_threads = 10
    items_per_thread = 50

    def worker(thread_idx: int):
        sid = f"thread_sess_{thread_idx}"
        for i in range(items_per_thread):
            orig = f"orig_{thread_idx}_{i}"
            dummy = f"dummy_{thread_idx}_{i}"
            vault.store_mapping(sid, orig, dummy)
            assert vault.get_dummy(sid, orig) == dummy
            assert vault.get_original(sid, dummy) == orig

    threads = [threading.Thread(target=worker, args=(t,)) for t in range(num_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert vault.active_sessions_count() == num_threads
