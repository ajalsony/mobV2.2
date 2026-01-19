from pathlib import Path
from datetime import datetime
import json
from typing import Dict, List, Optional


class SessionManager:
    """
    Manages forensic acquisition sessions.
    Each session represents a single forensic operation on a device.
    """

    def __init__(self, base_dir: str = "data/extracted"):
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)

        self.session_id: Optional[str] = None
        self.session_path: Optional[Path] = None
        self.metadata: Dict = {}
        self.evidence_log: List[Dict] = []

    # --------------------------------------------------
    # Session lifecycle
    # --------------------------------------------------

    def create_session(self, device_info: Dict) -> str:
        """
        Create a new forensic session.
        """
        timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        self.session_id = f"session_{timestamp}"
        self.session_path = self.base_dir / self.session_id
        self.session_path.mkdir(parents=True, exist_ok=True)

        self.metadata = {
            "session_id": self.session_id,
            "created_at": datetime.utcnow().isoformat() + "Z",
            "device_info": device_info,
            "status": "ACTIVE"
        }

        self._save_metadata()
        return self.session_id

    def close_session(self) -> None:
        """
        Finalize the session and lock metadata.
        """
        if not self.session_path:
            raise RuntimeError("No active session to close")

        self.metadata["status"] = "CLOSED"
        self.metadata["closed_at"] = datetime.utcnow().isoformat() + "Z"
        self._save_metadata()

    # --------------------------------------------------
    # Evidence handling
    # --------------------------------------------------

    def register_evidence(
        self,
        source_path: str,
        local_path: str,
        sha256: str,
        size: int
    ) -> None:
        """
        Register an extracted evidence file.
        """
        if not self.session_path:
            raise RuntimeError("No active session")

        record = {
            "source_path": source_path,
            "local_path": local_path,
            "sha256": sha256,
            "size": size,
            "extracted_at": datetime.utcnow().isoformat() + "Z"
        }

        self.evidence_log.append(record)
        self._save_evidence_log()

    # --------------------------------------------------
    # Paths
    # --------------------------------------------------

    def get_session_path(self) -> Path:
        if not self.session_path:
            raise RuntimeError("Session not initialized")
        return self.session_path

    def get_evidence_path(self) -> Path:
        path = self.get_session_path() / "evidence"
        path.mkdir(exist_ok=True)
        return path

    # --------------------------------------------------
    # Persistence
    # --------------------------------------------------

    def _save_metadata(self) -> None:
        meta_file = self.session_path / "session_metadata.json"
        with meta_file.open("w") as f:
            json.dump(self.metadata, f, indent=4)

    def _save_evidence_log(self) -> None:
        log_file = self.session_path / "evidence_log.json"
        with log_file.open("w") as f:
            json.dump(self.evidence_log, f, indent=4)

    # --------------------------------------------------
    # Read-only helpers
    # --------------------------------------------------

    def load_existing_session(self, session_id: str) -> None:
        """
        Load an existing session (read-only or resume).
        """
        session_path = self.base_dir / session_id
        if not session_path.exists():
            raise FileNotFoundError("Session not found")

        self.session_id = session_id
        self.session_path = session_path

        with (session_path / "session_metadata.json").open() as f:
            self.metadata = json.load(f)

        log_file = session_path / "evidence_log.json"
        if log_file.exists():
            with log_file.open() as f:
                self.evidence_log = json.load(f)
        else:
            self.evidence_log = []

