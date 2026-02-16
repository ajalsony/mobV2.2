import hashlib
from pathlib import Path
from typing import List, Dict, Optional
from datetime import datetime


class HashManager:
    """
    Handles cryptographic hashing for forensic evidence.
    Supports file hashing, directory hashing, verification,
    and forensic hash manifest generation.
    """

    ALGORITHMS = ["sha256", "sha512", "md5"]

    def __init__(self, default_algorithm: str = "sha256"):
        if default_algorithm not in self.ALGORITHMS:
            raise ValueError(f"Invalid algorithm: {default_algorithm}")
        self.default_algorithm = default_algorithm

    # --------------------------------------------------
    # Core Hashing
    # --------------------------------------------------

    def hash_file(self, file_path: str, algorithm: Optional[str] = None) -> str:
        algorithm = algorithm or self.default_algorithm

        if algorithm not in self.ALGORITHMS:
            raise ValueError(f"Unsupported algorithm: {algorithm}")

        path = Path(file_path)
        if not path.exists() or not path.is_file():
            raise FileNotFoundError(f"File not found: {file_path}")

        hasher = hashlib.new(algorithm)

        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                hasher.update(chunk)

        return hasher.hexdigest()

    def hash_multiple(self, file_path: str) -> Dict[str, str]:
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")

        algorithms = ["md5", "sha256"]
        hashers = {alg: hashlib.new(alg) for alg in algorithms}

        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                for hasher in hashers.values():
                    hasher.update(chunk)

        return {alg: h.hexdigest() for alg, h in hashers.items()}

    def hash_string(self, data: str, algorithm: Optional[str] = None) -> str:
        algorithm = algorithm or self.default_algorithm

        if algorithm not in self.ALGORITHMS:
            raise ValueError(f"Unsupported algorithm: {algorithm}")

        hasher = hashlib.new(algorithm)
        hasher.update(data.encode("utf-8"))
        return hasher.hexdigest()

    # --------------------------------------------------
    # Verification
    # --------------------------------------------------

    def verify_file(
        self, file_path: str, expected_hash: str, algorithm: Optional[str] = None
    ) -> bool:
        algorithm = algorithm or self.default_algorithm
        actual_hash = self.hash_file(file_path, algorithm)
        return actual_hash.lower() == expected_hash.lower()

    # --------------------------------------------------
    # Directory & Manifest Handling
    # --------------------------------------------------

    def hash_directory(self, directory: str) -> List[Dict]:
        base_path = Path(directory)
        if not base_path.exists():
            raise FileNotFoundError(f"Directory not found: {directory}")

        manifest = []

        for file in base_path.rglob("*"):
            if file.is_file():
                manifest.append(
                    {
                        "file": str(file),
                        "size": file.stat().st_size,
                        "sha256": self.hash_file(file, "sha256"),
                        "hashed_at": datetime.utcnow().isoformat() + "Z",
                    }
                )

        return manifest

    def save_manifest(self, manifest: List[Dict], output_file: str) -> None:
        output = Path(output_file)
        output.parent.mkdir(parents=True, exist_ok=True)

        with output.open("w", encoding="utf-8") as f:
            f.write("FORENSIC HASH MANIFEST\n")
            f.write("=" * 80 + "\n\n")

            for entry in manifest:
                f.write(f"File       : {entry['file']}\n")
                f.write(f"Size       : {entry['size']} bytes\n")
                f.write(f"SHA256     : {entry['sha256']}\n")
                f.write(f"Hashed At  : {entry['hashed_at']}\n")
                f.write("-" * 80 + "\n")

    def verify_manifest(self, manifest: List[Dict]) -> Dict[str, bool]:
        results = {}

        for entry in manifest:
            try:
                results[entry["file"]] = self.verify_file(
                    entry["file"], entry["sha256"], "sha256"
                )
            except Exception:
                results[entry["file"]] = False

        return results

    # --------------------------------------------------
    # Single-file forensic record
    # --------------------------------------------------

    def hash_with_metadata(self, file_path: str) -> Dict:
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")

        return {
            "file": str(path),
            "size": path.stat().st_size,
            "sha256": self.hash_file(path, "sha256"),
            "hashed_at": datetime.utcnow().isoformat() + "Z",
        }


# --------------------------------------------------
# Standalone test execution
# --------------------------------------------------

if __name__ == "__main__":
    try:
        hm = HashManager()

        test_file = "example.txt"  # change for testing

        if Path(test_file).exists():
            print("SHA256:", hm.hash_file(test_file))
            print("All Hashes:", hm.hash_multiple(test_file))

            record = hm.hash_with_metadata(test_file)
            print("\nForensic Record:")
            for k, v in record.items():
                print(f"{k}: {v}")
        else:
            print("Create a test file to verify hashing.")

    except Exception as e:
        print(f"Error: {e}")
