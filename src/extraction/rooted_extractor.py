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
        self.use_su_binary = True  # Default to true, updated in extract_all
        self.progress_callback = None
        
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
            
            # Bluetooth
            "bluetooth_keys": "/data/misc/bluedroid/",
            
            # Location
            "location_data": "/data/system/location/",
            
            # Lock Screen (Hash)
            "lock_screen": "/data/system/gatekeeper.password.key",
            
            # Keystore
            "keystore": "/data/misc/keystore/"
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
                    "app_chrome/Default/Login Data",
                    "app_chrome/Default/Top Sites",
                    "app_chrome/Default/Web Data",
                    "app_chrome/Default/Bookmarks"
                ]
            },
            
            "firefox": {
                "package": "org.mozilla.firefox",
                "databases": [
                    "files/mozilla/*.default/places.sqlite",
                    "files/mozilla/*.default/cookies.sqlite",
                    "files/mozilla/*.default/formhistory.sqlite",
                    "files/mozilla/*.default/permissions.sqlite"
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

    def _log(self, message: str):
        """Log message via callback or print"""
        if self.progress_callback:
            self.progress_callback(message)
        else:
            print(message)

    def extract_all(self, progress_callback=None, categories: List[str] = None) -> Dict:
        """
        Extract protected data (requires root).
        Optional categories list to extract only specific parts.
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
        
        if progress_callback:
            self.progress_callback = progress_callback
        
        if not results["is_rooted"]:
            results["errors"].append("Root access required but not available")
            return results
        
        # Create output directory
        self.output_dir.mkdir(parents=True, exist_ok=True)

        # Determine if we need 'su' or if we are already root (adb root)
        stdout, _, _ = self.adb.run_command(['shell', 'id'])
        self.use_su_binary = 'uid=0' not in stdout
        
        if not self.use_su_binary:
            self._log("[*] Running as root (adbd)")
        else:
            self._log("[*] Running with su binary")
        
        # Define what to extract
        extract_all_cats = categories is None or "all" in categories
        
        try:
            # 1. Extract system protected data
            if extract_all_cats or "system" in categories or "accounts" in categories:
                self._log("[*] Extracting system protected data...")
                results["system_data"] = self._extract_system_data(categories)
            
            # 2. Extract app databases
            if extract_all_cats or "apps" in categories or "whatsapp" in categories or "chrome" in categories or "telegram" in categories:
                self._log("[*] Extracting app databases...")
                results["app_databases"] = self._extract_app_databases(categories)
            
            # 3. Extract Wi-Fi passwords
            if extract_all_cats or "wifi" in categories:
                self._log("[*] Extracting Wi-Fi credentials...")
                results["wifi_credentials"] = self._extract_wifi_passwords()
            
            # 4. Extract Bluetooth Keys
            if extract_all_cats or "system" in categories:
                self._log("[*] Extracting Bluetooth Pairing Keys...")
                results["bluetooth_keys"] = self._extract_generic_directory("bluetooth_keys")
            
            # 5. Extract Location Data
            if extract_all_cats or "system" in categories:
                self._log("[*] Extracting Location Data...")
                results["location_data"] = self._extract_generic_directory("location_data")
            
            # 6. Extract Lock Screen Meta
            if extract_all_cats or "system" in categories:
                self._log("[*] Extracting Lock Screen Metadata...")
                results["lock_screen"] = self._extract_lockscreen_info()

            # 7. Generate reports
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

    def _extract_system_data(self, categories: List[str] = None) -> Dict:
        """Extract system-level protected files"""
        system_data = {
            "extracted": [],
            "errors": [],
            "warnings": []
        }
        
        extract_all = categories is None or "all" in categories
        
        for name, remote_path in self.PROTECTED_PATHS.items():
            # Filter based on name or category
            if not extract_all:
                if name == "accounts_db" and "accounts" not in categories: continue
                if name == "wifi_config" and "wifi" not in categories: continue
                if name == "lock_screen" and "system" not in categories: continue
                # Add more granular mapping as needed
                if "system" not in categories and name not in categories: continue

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
                
                self._log(f"  ✓ Processed {name} ({remote_path})")
                
            except Exception as e:
                self._log(f"  ! Error processing {name}: {str(e)}")
                system_data["errors"].append(f"{name}: {str(e)}")
        
        return system_data

    def _extract_generic_directory(self, path_key: str) -> Dict:
        """Extract a generic directory defined in PROTECTED_PATHS"""
        result = {"extracted": [], "errors": []}
        remote_path = self.PROTECTED_PATHS.get(path_key)
        
        if not remote_path:
            return result

        try:
            stdout, _, code = self._run_as_root(f'test -e {remote_path} && echo "exists"')
            if "exists" not in stdout:
                return result

            local_dir = self.output_dir / "system" / path_key
            local_dir.mkdir(parents=True, exist_ok=True)
            
            temp_path = f"/sdcard/forensic_temp_{path_key}"
            
            self._run_as_root(f'cp -r {remote_path} {temp_path}')
            self._run_as_root(f'chmod -R 777 {temp_path}')
            self.adb.pull_file(temp_path, str(local_dir))
            
            result["extracted"].append({
                "name": path_key,
                "remote_path": remote_path,
                "local_path": str(local_dir),
                "type": "directory"
            })
            
            self._run_as_root(f'rm -rf {temp_path}')
            
            self._log(f"  ✓ Extracted directory: {path_key}")
            
        except Exception as e:
            self._log(f"  ! Error extracting {path_key}: {str(e)}")
            result["errors"].append(f"{path_key}: {str(e)}")
            
        return result

    def _extract_lockscreen_info(self) -> Dict:
        """Extract metadata about lock screen (hash existence)"""
        result = {"found": False, "type": "Unknown", "error": None}
        try:
            remote_path = self.PROTECTED_PATHS["lock_screen"]
            stdout, _, code = self._run_as_root(f'ls -l {remote_path}')
            
            if code == 0 and "No such file" not in stdout:
                result["found"] = True
                result["info"] = stdout.strip()
                
                # Try to pull if possible (usually restricted even for root on modern Android without specific handling)
                # But we'll try standard pull via temp
                local_file = self.output_dir / "system" / "gatekeeper.password.key"
                local_file.parent.mkdir(parents=True, exist_ok=True)
                
                temp_path = f"/sdcard/gatekeeper_temp"
                self._run_as_root(f'cp {remote_path} {temp_path}')
                self._run_as_root(f'chmod 777 {temp_path}')
                self.adb.pull_file(temp_path, str(local_file))
                self._run_as_root(f'rm {temp_path}')
                
                if local_file.exists():
                     result["local_path"] = str(local_file)

        except Exception as e:
            result["error"] = str(e)
            
        return result

    def _extract_app_databases(self, categories: List[str] = None) -> Dict:
        """Extract databases from specific apps"""
        app_data = {
            "extracted": [],
            "errors": []
        }
        
        extract_all = categories is None or "all" in categories
        
        for app_name, app_info in self.APP_DATABASES.items():
            if not extract_all and app_name not in categories:
                continue

            try:
                package = app_info["package"]
                
                # Check if app is installed
                stdout, _, code = self.adb.run_command([
                    'shell', 'pm', 'list', 'packages', package
                ])
                
                if package not in stdout:
                    continue  # App not installed
                
                print(f"  → Extracting {app_name} databases...")
                self._log(f"  → Extracting {app_name} databases...")
                
                # Create local directory
                local_app_dir = self.output_dir / "apps" / app_name
                local_app_dir.mkdir(parents=True, exist_ok=True)
                
                # Also extract shared_prefs and cache
                self._extract_app_extras(package, app_name, local_app_dir, app_data)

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
                    self._log(f"      ✓ Extracted {extracted_count} database(s) for {app_name}")
                
            except Exception as e:
                self._log(f"      ! Error extracting {app_name}: {str(e)}")
                app_data["errors"].append(f"{app_name}: {str(e)}")
        
        return app_data

    def _extract_app_extras(self, package, app_name, local_app_dir, app_data):
        """Extract shared_prefs and cache for an app"""
        extras = [
            ("shared_prefs", f"/data/data/{package}/shared_prefs/"),
            ("cache", f"/data/data/{package}/cache/")
        ]
        
        for name, path in extras:
            try:
                stdout, _, code = self._run_as_root(f'test -e {path} && echo "exists"')
                if "exists" in stdout:
                    temp_path = f"/sdcard/forensic_{app_name}_{name}"
                    local_target = local_app_dir / name
                    local_target.mkdir(exist_ok=True)
                    
                    self._run_as_root(f'cp -r {path} {temp_path}')
                    self._run_as_root(f'chmod -R 777 {temp_path}')
                    self.adb.pull_file(temp_path, str(local_target))
                    self._run_as_root(f'rm -rf {temp_path}')
                    
                    app_data["extracted"].append({
                        "app": app_name,
                        "type": name,
                        "remote_path": path,
                        "local_path": str(local_target)
                    })
            except Exception:
                pass # Fail silently for extras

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
                self._log(f"      ✓ Extracted {len(wifi_data['networks'])} Wi-Fi network(s)")
            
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