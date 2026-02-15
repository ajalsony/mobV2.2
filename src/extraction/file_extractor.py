from pathlib import Path
from typing import List, Callable, Optional, Dict

from core.adb_handler import ADBHandler
from core.hash_manager import HashManager
from core.session_manager import SessionManager


class FileExtractor:
    """
    Handles logical file extraction from Android devices via ADB.
    """

    def __init__(
        self,
        adb: ADBHandler,
        hasher: HashManager,
        session: SessionManager,
        progress_callback: Optional[Callable[[str], None]] = None
    ):
        self.adb = adb
        self.hasher = hasher
        self.session = session
        self.progress = progress_callback or (lambda msg: None)

    # --------------------------------------------------
    # Core extraction
    # --------------------------------------------------

    def extract_files_by_extension(
        self,
        extensions: List[str],
        search_path: str = "/sdcard"
    ) -> Dict:
        """
        Extract files matching extensions from device storage.
        """
        if not extensions:
            raise ValueError("No extensions provided")

        evidence_dir = self.session.get_evidence_path()
        results = {
            "success": False,
            "files_extracted": 0,
            "total_size": 0,
            "errors": [],
            "files": []
        }

        self.progress(f"Scanning {search_path} for {extensions}")

        # Use adb find (safe for logical acquisition)
        stdout, stderr, code = self.adb.run_command(
            ["shell", f'find "{search_path}" -type f 2>/dev/null'],
            timeout=120
        )

        if code != 0 or not stdout:
            results["errors"].append("No files found or access denied")
            return results

        all_files = [f.strip() for f in stdout.split("\n") if f.strip()]
        targets = [
            f for f in all_files
            if any(f.lower().endswith(ext.lower()) for ext in extensions)
        ]

        self.progress(f"Found {len(targets)} matching files")

        for idx, remote_file in enumerate(targets, start=1):
            try:
                relative = remote_file.replace(search_path, "").lstrip("/")
                local_file = evidence_dir / relative
                local_file.parent.mkdir(parents=True, exist_ok=True)

                self.progress(f"[{idx}/{len(targets)}] Pulling {relative}")

                self.adb.pull_file(remote_file, str(local_file))

                size = local_file.stat().st_size
                sha256 = self.hasher.hash_file(str(local_file), "sha256")

                self.session.register_evidence(
                    source_path=remote_file,
                    local_path=str(local_file),
                    sha256=sha256,
                    size=size
                )

                results["files"].append({
                    "source": remote_file,
                    "local": str(local_file),
                    "sha256": sha256,
                    "size": size
                })

                results["files_extracted"] += 1
                results["total_size"] += size

            except Exception as e:
                results["errors"].append(str(e))

        results["success"] = results["files_extracted"] > 0
        return results

    # --------------------------------------------------
    # Convenience methods
    # --------------------------------------------------

    def extract_documents(self):
        return self.extract_files_by_extension(
            [".pdf", ".doc", ".docx", ".txt", ".odt"]
        )

    def extract_images(self):
        return self.extract_files_by_extension(
            [".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp"]
        )

    def extract_audio(self):
        return self.extract_files_by_extension(
            [".mp3", ".wav", ".m4a", ".aac", ".ogg"]
        )

    def extract_videos(self):
        return self.extract_files_by_extension(
            [".mp4", ".mkv", ".avi", ".mov", ".3gp"]
        )
