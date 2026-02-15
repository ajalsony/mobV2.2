from pathlib import Path
from datetime import datetime
from typing import Dict, List


class HiddenArtifactsExtractor:
    """
    Extracts hidden / high-value forensic artifacts.
    Handles both non-root and root-required paths safely.
    """

    NON_ROOT_PATHS = {
        "thumbnails": "/sdcard/.thumbnails",
        "camera_thumbnails": "/sdcard/DCIM/.thumbnails",
        "whatsapp_status": "/sdcard/Android/media/com.whatsapp/WhatsApp/Media/.Statuses",
        "downloads": "/sdcard/Download",
    }

    ROOT_PATHS = {
        "wifi_config": "/data/misc/wifi",
        "system_usage": "/data/system",
        "shared_prefs": "/data/data",
        "installed_apks": "/data/app",
    }

    def __init__(self, adb, session, hasher):
        self.adb = adb
        self.session = session
        self.hasher = hasher

        self.output_dir = self.session.get_session_path() / "hidden_artifacts"
        self.output_dir.mkdir(parents=True, exist_ok=True)

    # --------------------------------------------------
    # Public API
    # --------------------------------------------------

    def extract_all(self) -> Dict:
        results = {
            "non_root": self._extract_group(self.NON_ROOT_PATHS),
            "root": [],
            "errors": [],
            "started_at": datetime.utcnow().isoformat() + "Z"
        }

        if self.adb.is_rooted():
            results["root"] = self._extract_group(self.ROOT_PATHS)
        else:
            results["errors"].append("Root access not available – root paths skipped")

        return results

    # --------------------------------------------------
    # Internal helpers
    # --------------------------------------------------

    def _extract_group(self, paths: Dict[str, str]) -> List[Dict]:
        extracted = []

        for name, remote_path in paths.items():
            try:
                extracted.extend(self._extract_path(name, remote_path))
            except Exception as e:
                extracted.append({
                    "path": remote_path,
                    "error": str(e)
                })

        return extracted

    def _extract_path(self, label: str, remote_path: str) -> List[Dict]:
        local_base = self.output_dir / label
        local_base.mkdir(parents=True, exist_ok=True)

        stdout, _, code = self.adb.run_command(
            ["shell", f'find "{remote_path}" -type f 2>/dev/null']
        )

        if code != 0 or not stdout.strip():
            return []

        records = []

        for remote_file in stdout.splitlines():
            try:
                filename = Path(remote_file).name
                local_path = local_base / filename

                self.adb.pull_file(remote_file, str(local_path))

                record = {
                    "category": label,
                    "remote_path": remote_file,
                    "local_path": str(local_path),
                    "size": local_path.stat().st_size,
                    "sha256": self.hasher.hash_file(str(local_path), "sha256"),
                    "extracted_at": datetime.utcnow().isoformat() + "Z"
                }

                records.append(record)

                self.session.register_evidence(
                    source_path=remote_file,
                    local_path=str(local_path),
                    sha256=record["sha256"],
                    size=record["size"]
                )

            except Exception as e:
                records.append({
                    "remote_path": remote_file,
                    "error": str(e)
                })

        return records
