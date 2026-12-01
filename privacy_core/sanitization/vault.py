"""In-Memory Ephemeral Session Vault.

Maintains thread-safe, auto-expiring bidirectional mappings (original <-> dummy)
for prompt sanitization and response rehydration with zero disk persistence.
"""

import threading
import time
from typing import Dict, List, Optional

try:
    from privacy_core.models import VaultEntry
except ImportError:
    from dataclasses import dataclass

    @dataclass
    class VaultEntry:
        original_value: str
        dummy_value: str
        entity_type: str
        created_at: float
        expires_at: float



class EphemeralSessionVault:
    """Thread-safe, in-memory vault for session-bound sensitive entity mappings."""

    def __init__(self, ttl_seconds: int = 900, max_sessions: int = 5000):
        """Initialize the ephemeral vault.

        Args:
            ttl_seconds: Time-To-Live in seconds for session data (default 900s / 15m).
            max_sessions: Maximum concurrent sessions kept in memory.
        """
        self.ttl_seconds = ttl_seconds
        self.max_sessions = max_sessions
        self._lock = threading.RLock()

        # Storage structures:
        # _sessions[session_id] = {
        #     "created_at": float,
        #     "last_accessed": float,
        #     "forward": {original: dummy},
        #     "reverse": {dummy: original},
        #     "entries": {original: VaultEntry}
        # }
        self._sessions: Dict[str, Dict] = {}

    def _cleanup_expired_locked(self) -> None:
        """Internal helper to prune expired sessions. Must be called with lock held."""
        now = time.time()
        expired_ids = [
            sid
            for sid, data in self._sessions.items()
            if (now - data["last_accessed"]) > self.ttl_seconds
        ]
        for sid in expired_ids:
            del self._sessions[sid]

    def store_mapping(
        self,
        session_id: str,
        original: str,
        dummy: str,
        entity_type: str = "UNKNOWN",
    ) -> None:
        """Store a bidirectional mapping between original real value and dummy surrogate.

        Args:
            session_id: Unique session identifier.
            original: Real sensitive entity string.
            dummy: Synthetic surrogate string.
            entity_type: Category/type of entity.
        """
        now = time.time()
        expires_at = now + self.ttl_seconds

        with self._lock:
            self._cleanup_expired_locked()

            if session_id not in self._sessions:
                # If capacity reached, remove oldest session
                if len(self._sessions) >= self.max_sessions:
                    oldest_sid = min(self._sessions, key=lambda k: self._sessions[k]["last_accessed"])
                    del self._sessions[oldest_sid]

                self._sessions[session_id] = {
                    "created_at": now,
                    "last_accessed": now,
                    "forward": {},
                    "reverse": {},
                    "entries": {},
                }

            session_data = self._sessions[session_id]
            session_data["last_accessed"] = now
            session_data["forward"][original] = dummy
            session_data["reverse"][dummy] = original
            session_data["entries"][original] = VaultEntry(
                original_value=original,
                dummy_value=dummy,
                entity_type=entity_type,
                created_at=now,
                expires_at=expires_at,
            )

    def get_dummy(self, session_id: str, original: str) -> Optional[str]:
        """Lookup existing dummy value for an original string in this session."""
        with self._lock:
            self._cleanup_expired_locked()
            session_data = self._sessions.get(session_id)
            if not session_data:
                return None
            session_data["last_accessed"] = time.time()
            return session_data["forward"].get(original)

    def get_original(self, session_id: str, dummy: str) -> Optional[str]:
        """Lookup original string from a dummy value in this session."""
        with self._lock:
            self._cleanup_expired_locked()
            session_data = self._sessions.get(session_id)
            if not session_data:
                return None
            session_data["last_accessed"] = time.time()
            return session_data["reverse"].get(dummy)

    def get_session_mappings(self, session_id: str) -> Dict[str, str]:
        """Retrieve reverse mapping dictionary {dummy: original} for response restoration."""
        with self._lock:
            self._cleanup_expired_locked()
            session_data = self._sessions.get(session_id)
            if not session_data:
                return {}
            session_data["last_accessed"] = time.time()
            return dict(session_data["reverse"])

    def get_forward_mappings(self, session_id: str) -> Dict[str, str]:
        """Retrieve forward mapping dictionary {original: dummy} for prompt inspection."""
        with self._lock:
            self._cleanup_expired_locked()
            session_data = self._sessions.get(session_id)
            if not session_data:
                return {}
            session_data["last_accessed"] = time.time()
            return dict(session_data["forward"])

    def clear_session(self, session_id: str) -> None:
        """Immediately and explicitly purge all mappings for a session."""
        with self._lock:
            if session_id in self._sessions:
                del self._sessions[session_id]

    def clear_all(self) -> None:
        """Purge all sessions and memory."""
        with self._lock:
            self._sessions.clear()

    def active_sessions_count(self) -> int:
        """Return the number of active, non-expired sessions."""
        with self._lock:
            self._cleanup_expired_locked()
            return len(self._sessions)
