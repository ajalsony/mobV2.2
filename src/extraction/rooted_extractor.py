"""
Rooted Device Extractor for Android Forensics
Extracts protected data requiring root access

REQUIRES: Root access (su binary)
USE: Only with proper legal authorization
"""

from pathlib import Path
from typing import Dict, List
from datetime import datetime
import json


class RootedExtractor:
    """
    Extracts data requiring root access.
    Only works on rooted devices or emulators.
    """

    def __init__(self, adb, session, hasher):
        self.adb = adb
        self.session = session
        self.hasher = hasher
        self.output_dir = self.session.get_session_path() / "rooted_extraction"
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.use_su_binary = True  # Default to true, updated in extract_all
        
        # Critical data locations
        self.PROTECTED_PATHS = {
            # Wi-Fi credentials
            "wifi_config": "/data/misc/wifi/wpa_supplicant.conf",
            "wifi_config_store": "/data/misc/wifi/WifiConfigStore.xml",
            
            # System databases
            "accounts_db": "/data/system_ce/0/accounts_ce.db",
            "settings_db": "/data/system/users/0/settings_secure.xml",
            "packages_xml": "/data/system/packages.xml",
            "packages_list": "/data/system/packages.list",
            
            # Usage stats
            "battery_stats": "/data/system/batterystats.bin",
            "usage_stats_dir": "/data/system/usagestats",
            
            # Telephony
            "telephony_db": "/data/user_de/0/com.android.providers.telephony/databases/",
            
            # Contacts
            "contacts_db": "/data/data/com.android.providers.contacts/databases/contacts2.db",
            
            # Call logs
            "calllog_db": "/data/data/com.android.providers.contacts/databases/calllog.db",
            
            # SMS/MMS
            "sms_db": "/data/data/com.android.providers.telephony/databases/mmssms.db",
            
            # Downloads
            "downloads_db": "/data/data/com.android.providers.downloads/databases/downloads.db",
        }
        
        # App-specific databases
        self.APP_DATABASES = {
            # Messaging apps
            "whatsapp": {
                "package": "com.whatsapp",
                "databases": [
                    "msgstore.db",
                    "wa.db",
                    "chatsettings.db",
                    "axolotl.db"
                ]
            },
            "telegram": {
                "package": "org.telegram.messenger",
                "databases": [
                    "cache4.db",
                    "dialogs.db"
                ]
            },
            "signal": {
                "package": "org.thoughtcrime.securesms",
                "databases": [
                    "signal.db"
                ]
            },
            "messenger": {
                "package": "com.facebook.orca",
                "databases": [
                    "threads_db2",
                    "contacts_db2"
                ]
            },
            
            # Browsers
            "chrome": {
                "package": "com.android.chrome",
                "databases": [
                    "app_chrome/Default/History",
                    "app_chrome/Default/Cookies",
                    "app_chrome/Default/Login Data"
                ]
            },
            
            # Social media
            "instagram": {
                "package": "com.instagram.android",
                "databases": [
                    "direct.db",
                    "mainFeed.db"
                ]
            },
            "facebook": {
                "package": "com.facebook.katana",
                "databases": [
                    "threads_db2",
                    "contacts_db2"
                ]
            },
            
            # Email
            "gmail": {
                "package": "com.google.android.gm",
                "databases": [
                    "mailstore.*.db",
                    "EmailProvider.db"
                ]
            }
        }

    def extract_all(self) -> Dict:
        """
        Extract all protected data (requires root).
        """
        results = {
            "success": False,
            "is_rooted": self.adb.is_rooted(),
            "system_data": {},
            "app_databases": {},
            "extracted_files": [],
            "errors": [],
            "warnings": [],
            "extracted_at": datetime.utcnow().isoformat() + "Z"
        }
        
        # Try to switch to root (adb root) if available
        if hasattr(self.adb, 'switch_to_root'):
            self.adb.switch_to_root()

        results["is_rooted"] = self.adb.is_rooted()
        
        if not results["is_rooted"]:
            results["errors"].append("Root access required but not available")
            return results

        # Determine if we need 'su' or if we are already root (adb root)
        stdout, _, _ = self.adb.run_command(['shell', 'id'])
        self.use_su_binary = 'uid=0' not in stdout
        if not self.use_su_binary:
            print("[*] Running as root (adbd)")
        else:
            print("[*] Running with su binary")
        
        try:
            # 1. Extract system protected data
            print("[*] Extracting system protected data...")
            results["system_data"] = self._extract_system_data()
            
            # 2. Extract app databases
            print("[*] Extracting app databases...")
            results["app_databases"] = self._extract_app_databases()
            
            # 3. Extract Wi-Fi passwords
            print("[*] Extracting Wi-Fi credentials...")
            results["wifi_credentials"] = self._extract_wifi_passwords()
            
            # 4. Generate reports
            self._create_report(results)
            
            results["success"] = True
            
        except Exception as e:
            results["errors"].append(f"Root extraction failed: {str(e)}")
        
        return results

    def _run_as_root(self, command: str) -> tuple:
        """Run command with root privileges (su or direct)"""
        if self.use_su_binary:
            return self.adb.run_command(['shell', 'su', '-c', command])
        else:
            return self.adb.run_command(['shell', command])

    def _extract_system_data(self) -> Dict:
        """Extract system-level protected files"""
        system_data = {
            "extracted": [],
            "errors": []
        }
        
        for name, remote_path in self.PROTECTED_PATHS.items():
            try:
                # Check if file/directory exists
                # Check if file/directory exists
                stdout, _, code = self._run_as_root(f'test -e {remote_path} && echo "exists"')
                
                if "exists" not in stdout:
                    system_data["warnings"] = system_data.get("warnings", [])
                    system_data["warnings"].append(f"{name}: File not found")
                    continue
                
                # Create local directory
                local_dir = self.output_dir / "system" / name
                local_dir.mkdir(parents=True, exist_ok=True)
                
                # Copy to temporary location accessible by ADB
                temp_path = f"/sdcard/forensic_temp_{name}"
                
                # Copy with root privileges
                self._run_as_root(f'cp -r {remote_path} {temp_path}')
                
                # Make readable
                self._run_as_root(f'chmod -R 777 {temp_path}')
                
                # Pull file
                if remote_path.endswith(('.db', '.xml', '.conf', '.bin', '.list')):
                    # Single file
                    local_file = local_dir / Path(remote_path).name
                    self.adb.pull_file(temp_path, str(local_file))
                    
                    if local_file.exists():
                        sha256 = self.hasher.hash_file(str(local_file), "sha256")
                        
                        system_data["extracted"].append({
                            "name": name,
                            "remote_path": remote_path,
                            "local_path": str(local_file),
                            "size": local_file.stat().st_size,
                            "sha256": sha256
                        })
                        
                        self.session.register_evidence(
                            source_path=remote_path,
                            local_path=str(local_file),
                            sha256=sha256,
                            size=local_file.stat().st_size
                        )
                else:
                    # Directory - pull recursively
                    self.adb.pull_file(temp_path, str(local_dir))
                    
                    system_data["extracted"].append({
                        "name": name,
                        "remote_path": remote_path,
                        "local_path": str(local_dir),
                        "type": "directory"
                    })
                
                # Cleanup temp
                self._run_as_root(f'rm -rf {temp_path}')
                
            except Exception as e:
                system_data["errors"].append(f"{name}: {str(e)}")
        
        return system_data

    def _extract_app_databases(self) -> Dict:
        """Extract databases from specific apps"""
        app_data = {
            "extracted": [],
            "errors": []
        }
        
        for app_name, app_info in self.APP_DATABASES.items():
            try:
                package = app_info["package"]
                
                # Check if app is installed
                stdout, _, code = self.adb.run_command([
                    'shell', 'pm', 'list', 'packages', package
                ])
                
                if package not in stdout:
                    continue  # App not installed
                
                print(f"  → Extracting {app_name} databases...")
                
                # Create local directory
                local_app_dir = self.output_dir / "apps" / app_name
                local_app_dir.mkdir(parents=True, exist_ok=True)
                
                extracted_count = 0
                
                for db_name in app_info["databases"]:
                    # Handle wildcards (e.g., mailstore.*.db)
                    if "*" in db_name:
                        db_path = f"/data/data/{package}/databases/"
                        pattern = db_name
                        
                        # Find matching files
                        stdout, _, code = self._run_as_root(f'find {db_path} -name "{pattern}" 2>/dev/null')
                        
                        db_files = [f.strip() for f in stdout.split('\n') if f.strip()]
                    else:
                        # Handle paths with subdirectories (e.g., app_chrome/Default/History)
                        if "/" in db_name:
                            db_path = f"/data/data/{package}/{db_name}"
                        else:
                            db_path = f"/data/data/{package}/databases/{db_name}"
                        
                        db_files = [db_path]
                    
                    for db_file in db_files:
                        try:
                            # Copy to temp location
                            temp_path = f"/sdcard/forensic_app_{app_name}_{Path(db_file).name}"
                            
                            self._run_as_root(f'cp {db_file} {temp_path}')
                            
                            self._run_as_root(f'chmod 777 {temp_path}')
                            
                            # Pull file
                            local_file = local_app_dir / Path(db_file).name
                            self.adb.pull_file(temp_path, str(local_file))
                            
                            if local_file.exists():
                                sha256 = self.hasher.hash_file(str(local_file), "sha256")
                                
                                app_data["extracted"].append({
                                    "app": app_name,
                                    "package": package,
                                    "database": db_file,
                                    "local_path": str(local_file),
                                    "size": local_file.stat().st_size,
                                    "sha256": sha256
                                })
                                
                                self.session.register_evidence(
                                    source_path=db_file,
                                    local_path=str(local_file),
                                    sha256=sha256,
                                    size=local_file.stat().st_size
                                )
                                
                                extracted_count += 1
                            
                            # Cleanup
                            self._run_as_root(f'rm {temp_path}')
                            
                        except Exception as e:
                            app_data["errors"].append(f"{app_name}/{db_file}: {str(e)}")
                
                if extracted_count > 0:
                    print(f"      ✓ Extracted {extracted_count} database(s)")
                
            except Exception as e:
                app_data["errors"].append(f"{app_name}: {str(e)}")
        
        return app_data

    def _extract_wifi_passwords(self) -> Dict:
        """Extract Wi-Fi SSID and passwords"""
        wifi_data = {
            "networks": [],
            "errors": []
        }
        
        try:
            # Try wpa_supplicant.conf (older Android)
            stdout, _, code = self._run_as_root('cat /data/misc/wifi/wpa_supplicant.conf 2>/dev/null')
            
            if code == 0 and stdout.strip():
                networks = self._parse_wpa_supplicant(stdout)
                wifi_data["networks"].extend(networks)
            
            # Try WifiConfigStore.xml (newer Android)
            stdout, _, code = self._run_as_root('cat /data/misc/wifi/WifiConfigStore.xml 2>/dev/null')
            
            if code == 0 and stdout.strip():
                networks = self._parse_wifi_config_store(stdout)
                wifi_data["networks"].extend(networks)
            
            # Save to file
            if wifi_data["networks"]:
                wifi_file = self.output_dir / "wifi_credentials.json"
                with wifi_file.open("w") as f:
                    json.dump(wifi_data, f, indent=2)
                
                print(f"      ✓ Extracted {len(wifi_data['networks'])} Wi-Fi network(s)")
            
        except Exception as e:
            wifi_data["errors"].append(str(e))
        
        return wifi_data

    def _parse_wpa_supplicant(self, content: str) -> List[Dict]:
        """Parse wpa_supplicant.conf format"""
        networks = []
        current_network = {}
        
        for line in content.split('\n'):
            line = line.strip()
            
            if line.startswith('network={'):
                current_network = {}
            
            elif line.startswith('ssid='):
                current_network['ssid'] = line.split('=', 1)[1].strip('"')
            
            elif line.startswith('psk='):
                current_network['password'] = line.split('=', 1)[1].strip('"')
            
            elif line == '}' and current_network:
                networks.append(current_network)
                current_network = {}
        
        return networks

    def _parse_wifi_config_store(self, content: str) -> List[Dict]:
        """Parse WifiConfigStore.xml format"""
        import re
        networks = []
        
        # Extract SSID and PreSharedKey
        ssid_pattern = r'<string name="SSID">(.*?)</string>'
        psk_pattern = r'<string name="PreSharedKey">(.*?)</string>'
        
        ssids = re.findall(ssid_pattern, content)
        psks = re.findall(psk_pattern, content)
        
        for ssid, psk in zip(ssids, psks):
            if ssid and psk:
                networks.append({
                    'ssid': ssid.strip('"'),
                    'password': psk.strip('"')
                })
        
        return networks

    def _create_report(self, results: Dict):
        """Create comprehensive report of rooted extraction"""
        report_file = self.output_dir / "rooted_extraction_report.txt"
        
        with report_file.open("w", encoding="utf-8") as f:
            f.write("=" * 80 + "\n")
            f.write("ROOTED DEVICE FORENSIC EXTRACTION REPORT\n")
            f.write("=" * 80 + "\n\n")
            
            # System data
            f.write("SYSTEM PROTECTED DATA:\n")
            f.write("-" * 80 + "\n")
            system_data = results.get("system_data", {})
            for item in system_data.get("extracted", []):
                f.write(f"\n{item['name']}:\n")
                f.write(f"  Remote: {item['remote_path']}\n")
                f.write(f"  Local:  {item['local_path']}\n")
                if 'sha256' in item:
                    f.write(f"  SHA256: {item['sha256']}\n")
            f.write("\n")
            
            # App databases
            f.write("APPLICATION DATABASES:\n")
            f.write("-" * 80 + "\n")
            app_data = results.get("app_databases", {})
            
            apps_extracted = {}
            for item in app_data.get("extracted", []):
                app = item['app']
                if app not in apps_extracted:
                    apps_extracted[app] = []
                apps_extracted[app].append(item)
            
            for app, items in apps_extracted.items():
                f.write(f"\n{app.upper()}:\n")
                for item in items:
                    f.write(f"  • {Path(item['database']).name}\n")
                    f.write(f"    Local: {item['local_path']}\n")
                    f.write(f"    Size:  {item['size']:,} bytes\n")
            f.write("\n")
            
            # Wi-Fi credentials
            wifi_data = results.get("wifi_credentials", {})
            if wifi_data.get("networks"):
                f.write("WI-FI CREDENTIALS:\n")
                f.write("-" * 80 + "\n")
                for network in wifi_data["networks"]:
                    f.write(f"\nSSID: {network.get('ssid', 'Unknown')}\n")
                    f.write(f"Password: {network.get('password', 'Not found')}\n")
                f.write("\n")
            
            # Errors
            all_errors = (system_data.get("errors", []) +
                         app_data.get("errors", []) +
                         wifi_data.get("errors", []))
            
            if all_errors:
                f.write("ERRORS:\n")
                f.write("-" * 80 + "\n")
                for error in all_errors:
                    f.write(f"  • {error}\n")
                f.write("\n")
            
            f.write("=" * 80 + "\n")
            f.write("⚠️  SENSITIVE DATA - MAINTAIN CHAIN OF CUSTODY\n")
            f.write("=" * 80 + "\n")