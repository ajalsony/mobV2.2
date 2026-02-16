"""
System Information Extractor for Android Forensics
Comprehensive device and system data extraction
"""

from pathlib import Path
from typing import Dict, List
from datetime import datetime
import json


class SystemInfoExtractor:
    """
    Extracts comprehensive system information from Android devices.
    Includes device details, accounts, network info, and more.
    """

    def __init__(self, adb, session, hasher):
        self.adb = adb
        self.session = session
        self.hasher = hasher
        self.output_dir = self.session.get_session_path() / "system_info"

    def extract_all(self) -> Dict:
        """Extract all system information"""
        results = {
            "success": False,
            "device_info": {},
            "accounts": [],
            "network_info": {},
            "battery_info": {},
            "storage_info": {},
            "settings": {},
            "errors": [],
            "extracted_at": datetime.utcnow().isoformat() + "Z"
        }

        try:
            # Extract all components
            results["device_info"] = self._extract_device_info()
            results["accounts"] = self._extract_accounts()
            results["network_info"] = self._extract_network_info()
            results["battery_info"] = self._extract_battery_info()
            results["storage_info"] = self._extract_storage_info()
            results["storage_info"] = self._extract_storage_info()
            results["settings"] = self._extract_settings()
            
            # Create output directory
            self.output_dir.mkdir(parents=True, exist_ok=True)
            
            # Save to JSON
            output_file = self.output_dir / "system_info.json"
            with output_file.open("w", encoding="utf-8") as f:
                json.dump(results, f, indent=2, ensure_ascii=False)
            
            # Hash for evidence
            sha256 = self.hasher.hash_file(str(output_file), "sha256")
            
            self.session.register_evidence(
                source_path="system://device_info",
                local_path=str(output_file),
                sha256=sha256,
                size=output_file.stat().st_size
            )
            
            # Create readable report
            self._create_report(results)
            
            results["success"] = True
            
        except Exception as e:
            results["errors"].append(f"System info extraction failed: {str(e)}")
        
        return results

    def _extract_device_info(self) -> Dict:
        """Extract comprehensive device information"""
        info = {}
        
        # Get all build properties
        properties = [
            ("manufacturer", "ro.product.manufacturer"),
            ("brand", "ro.product.brand"),
            ("model", "ro.product.model"),
            ("device", "ro.product.device"),
            ("board", "ro.product.board"),
            ("hardware", "ro.hardware"),
            ("android_version", "ro.build.version.release"),
            ("sdk_version", "ro.build.version.sdk"),
            ("build_id", "ro.build.id"),
            ("build_display_id", "ro.build.display.id"),
            ("build_type", "ro.build.type"),
            ("build_tags", "ro.build.tags"),
            ("build_date", "ro.build.date"),
            ("security_patch", "ro.build.version.security_patch"),
            ("bootloader", "ro.bootloader"),
            ("baseband", "gsm.version.baseband"),
            ("kernel_version", "ro.kernel.version"),
            ("serial", "ro.serialno"),
        ]
        
        for key, prop in properties:
            stdout, _, code = self.adb.run_command(['shell', 'getprop', prop])
            if code == 0 and stdout.strip():
                info[key] = stdout.strip()
            else:
                info[key] = "Unknown"
        
        # Get IMEI (may fail on newer Android)
        stdout, _, code = self.adb.run_command([
            'shell', 'service', 'call', 'iphonesubinfo', '1'
        ])
        if code == 0:
            info["imei_status"] = "Retrieved (processing required)"
        else:
            info["imei_status"] = "Not accessible (Android 8+)"
        
        # Check root status
        info["rooted"] = self.adb.is_rooted()
        
        # Screen info
        stdout, _, code = self.adb.run_command(['shell', 'wm', 'size'])
        if code == 0:
            info["screen_resolution"] = stdout.strip().replace("Physical size: ", "")
        
        stdout, _, code = self.adb.run_command(['shell', 'wm', 'density'])
        if code == 0:
            info["screen_density"] = stdout.strip().replace("Physical density: ", "")
        
        return info

    def _extract_accounts(self) -> List[Dict]:
        """Extract account information"""
        accounts = []
        
        stdout, _, code = self.adb.run_command([
            'shell', 'dumpsys', 'account'
        ])
        
        if code == 0 and stdout:
            # Parse account information
            lines = stdout.split('\n')
            current_account = None
            
            for line in lines:
                line = line.strip()
                
                if "Account {" in line:
                    if current_account:
                        accounts.append(current_account)
                    current_account = {}
                
                elif current_account is not None:
                    if "name=" in line:
                        current_account["name"] = line.split("name=")[1].split(",")[0].strip()
                    elif "type=" in line:
                        current_account["type"] = line.split("type=")[1].split("}")[0].strip()
            
            if current_account:
                accounts.append(current_account)
        
        return accounts

    def _extract_network_info(self) -> Dict:
        """Extract network and connectivity information"""
        network_info = {}
        
        # WiFi information
        stdout, _, code = self.adb.run_command(['shell', 'dumpsys', 'wifi'])
        if code == 0:
            network_info["wifi_enabled"] = "Wi-Fi is enabled" in stdout
            
            # Current connection
            if "mNetworkInfo" in stdout:
                for line in stdout.split('\n'):
                    if "SSID:" in line:
                        network_info["current_ssid"] = line.split("SSID:")[1].strip()
                        break
        
        # IP configuration
        stdout, _, code = self.adb.run_command(['shell', 'ip', 'addr', 'show'])
        if code == 0:
            network_info["ip_configuration"] = stdout.strip()
        
        # Network statistics
        stdout, _, code = self.adb.run_command(['shell', 'dumpsys', 'netstats'])
        if code == 0:
            network_info["network_stats_available"] = True
        
        # Bluetooth
        stdout, _, code = self.adb.run_command(['shell', 'dumpsys', 'bluetooth_manager'])
        if code == 0:
            network_info["bluetooth_available"] = True
            # Extract paired devices
            paired_devices = []
            for line in stdout.split('\n'):
                if "Bonded devices:" in line:
                    continue
                if "Device" in line and ":" in line:
                    paired_devices.append(line.strip())
            
            if paired_devices:
                network_info["bluetooth_paired_devices"] = paired_devices[:10]
        
        return network_info

    def _extract_battery_info(self) -> Dict:
        """Extract battery information"""
        battery_info = {}
        
        stdout, _, code = self.adb.run_command(['shell', 'dumpsys', 'battery'])
        if code == 0:
            for line in stdout.split('\n'):
                line = line.strip()
                if ":" in line:
                    key, value = line.split(":", 1)
                    battery_info[key.strip()] = value.strip()
        
        return battery_info

    def _extract_storage_info(self) -> Dict:
        """Extract storage information"""
        storage_info = {}
        
        # Disk usage
        stdout, _, code = self.adb.run_command(['shell', 'df', '/sdcard'])
        if code == 0:
            storage_info["sdcard_usage"] = stdout.strip()
        
        # Storage statistics
        stdout, _, code = self.adb.run_command(['shell', 'dumpsys', 'diskstats'])
        if code == 0:
            for line in stdout.split('\n'):
                if "Data-Free:" in line or "Cache-Free:" in line or "System-Free:" in line:
                    storage_info[line.split(":")[0].strip()] = line.split(":")[1].strip()
        
        return storage_info

    def _extract_settings(self) -> Dict:
        """Extract system settings"""
        settings = {
            "system": {},
            "secure": {},
            "global": {}
        }
        
        # System settings
        stdout, _, code = self.adb.run_command(['shell', 'settings', 'list', 'system'])
        if code == 0:
            for line in stdout.split('\n'):
                if "=" in line:
                    key, value = line.split("=", 1)
                    settings["system"][key.strip()] = value.strip()
        
        # Secure settings
        stdout, _, code = self.adb.run_command(['shell', 'settings', 'list', 'secure'])
        if code == 0:
            for line in stdout.split('\n'):
                if "=" in line:
                    key, value = line.split("=", 1)
                    settings["secure"][key.strip()] = value.strip()
        
        # Global settings
        stdout, _, code = self.adb.run_command(['shell', 'settings', 'list', 'global'])
        if code == 0:
            for line in stdout.split('\n'):
                if "=" in line:
                    key, value = line.split("=", 1)
                    settings["global"][key.strip()] = value.strip()
        
        return settings

    def _create_report(self, results: Dict):
        """Create human-readable system info report"""
        report_file = self.output_dir / "system_info_report.txt"
        
        with report_file.open("w", encoding="utf-8") as f:
            f.write("=" * 80 + "\n")
            f.write("SYSTEM INFORMATION EXTRACTION REPORT\n")
            f.write("=" * 80 + "\n\n")
            
            # Device Information
            f.write("DEVICE INFORMATION:\n")
            f.write("-" * 80 + "\n")
            for key, value in results["device_info"].items():
                f.write(f"{key:25}: {value}\n")
            f.write("\n")
            
            # Accounts
            f.write("ACCOUNTS:\n")
            f.write("-" * 80 + "\n")
            for account in results["accounts"]:
                f.write(f"Name: {account.get('name', 'Unknown')}\n")
                f.write(f"Type: {account.get('type', 'Unknown')}\n\n")
            
            # Network
            f.write("NETWORK INFORMATION:\n")
            f.write("-" * 80 + "\n")
            for key, value in results["network_info"].items():
                if isinstance(value, list):
                    f.write(f"{key}:\n")
                    for item in value:
                        f.write(f"  - {item}\n")
                else:
                    f.write(f"{key}: {value}\n")
            f.write("\n")
            
            # Battery
            f.write("BATTERY INFORMATION:\n")
            f.write("-" * 80 + "\n")
            for key, value in results["battery_info"].items():
                f.write(f"{key:25}: {value}\n")
            f.write("\n")
            
            # Storage
            f.write("STORAGE INFORMATION:\n")
            f.write("-" * 80 + "\n")
            for key, value in results["storage_info"].items():
                f.write(f"{key}: {value}\n")