from pathlib import Path
from typing import Dict, List
from datetime import datetime


class WhatsAppExtractor:
    """
    Extracts WhatsApp media files using ADB
    (Non-rooted, lawful acquisition)
    """

    WHATSAPP_MEDIA_BASE = "/sdcard/Android/media/com.whatsapp/WhatsApp/Media"

    MEDIA_FOLDERS = {
        "voice_notes": "WhatsApp Voice Notes",
        "images": "WhatsApp Images",
        "videos": "WhatsApp Video",
        "audio": "WhatsApp Audio",
        "documents": "WhatsApp Documents",
    }

    def __init__(self, adb, session, hasher):
        self.adb = adb
        self.session = session
        self.hasher = hasher

        self.output_dir = self.session.get_evidence_path() / "whatsapp"
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def extract_all(self) -> Dict:
        results = {
            "extracted": [],
            "errors": [],
            "started_at": datetime.utcnow().isoformat() + "Z"
        }

        for media_type in self.MEDIA_FOLDERS:
            try:
                extracted = self.extract_media_type(media_type)
                results["extracted"].extend(extracted)
            except Exception as e:
                results["errors"].append(str(e))

        return results

    def extract_media_type(self, media_type: str) -> List[Dict]:
        if media_type not in self.MEDIA_FOLDERS:
            raise ValueError(f"Unsupported media type: {media_type}")

        remote_dir = f"{self.WHATSAPP_MEDIA_BASE}/{self.MEDIA_FOLDERS[media_type]}"
        local_dir = self.output_dir / media_type
        local_dir.mkdir(parents=True, exist_ok=True)

        extracted = []

        stdout, _, code = self.adb.run_command(
            ["shell", f'find "{remote_dir}" -type f 2>/dev/null']
        )

        if code != 0 or not stdout.strip():
            return extracted

        for remote_file in stdout.splitlines():
            try:
                local_path = local_dir / Path(remote_file).name
                self.adb.pull_file(remote_file, str(local_path))

                sha256 = self.hasher.hash_file(str(local_path), "sha256")
                size = local_path.stat().st_size

                self.session.register_evidence(
                    source_path=remote_file,
                    local_path=str(local_path),
                    sha256=sha256,
                    size=size
                )

                extracted.append({
                    "remote": remote_file,
                    "local": str(local_path),
                    "sha256": sha256,
                    "size": size
                })

            except Exception as e:
                extracted.append({
                    "remote": remote_file,
                    "error": str(e)
                })

        return extracted
