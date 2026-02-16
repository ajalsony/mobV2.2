"""
Installed Applications Extractor for Android Forensics
Extracts app information, permissions, and APK files
"""

from pathlib import Path
from typing import Dict, List
from datetime import datetime
import json
import re


class AppsExtractor:
    """
    Extracts installed applications information including:
    - Package names and versions
    - Installation dates
    - Permissions granted
    - APK extraction
    - App usage statistics
    """

    def __init__(self, adb, session, hasher):
        self.adb = adb
        self.session = session
        self.hasher = hasher
        self.output_dir = self.session.get_session_path() / "applications"
        
        # APK storage
        self.apk_dir = self.output_dir / "apk_files"

    def extract_all(self, extract_apks: bool = False) -> Dict:
        """Extract all application information"""
        results = {
            "success": False,
            "applications": [],
            "total_apps": 0,
            "system_apps": 0,
            "user_apps": 0,
            "statistics": {},
            "usage_stats": {},
            "errors": [],
            "extracted_at": datetime.utcnow().isoformat() + "Z"
        }

        try:
            # Get installed applications
            apps = self._extract_installed_apps()
            results["applications"] = apps
            results["total_apps"] = len(apps)
            
            # Count system vs user apps
            for app in apps:
                if app.get("system_app", False):
                    results["system_apps"] += 1
                else:
                    results["user_apps"] += 1
            
            # Get permissions analysis
            results["statistics"] = self._analyze_permissions(apps)
            
            # Get app usage statistics
            results["usage_stats"] = self._extract_usage_stats()
            
            # Extract APKs if requested
            if extract_apks:
                self._extract_apks(apps)
            
            # Create output directory
            self.output_dir.mkdir(parents=True, exist_ok=True)
            
            # Save to JSON
            output_file = self.output_dir / "applications.json"
            with output_file.open("w", encoding="utf-8") as f:
                json.dump(results, f, indent=2, ensure_ascii=False)
            
            # Hash for evidence
            sha256 = self.hasher.hash_file(str(output_file), "sha256")
            
            self.session.register_evidence(
                source_path="package_manager://applications",
                local_path=str(output_file),
                sha256=sha256,
                size=output_file.stat().st_size
            )
            
            # Create reports
            self._create_detailed_report(results)
            self._create_permissions_report(apps)
            
            results["success"] = True
            
        except Exception as e:
            results["errors"].append(f"Apps extraction failed: {str(e)}")
        
        return results

    def _extract_installed_apps(self) -> List[Dict]:
        """Get list of all installed applications"""
        apps = []
        
        # Get package list with paths
        stdout, _, code = self.adb.run_command([
            'shell', 'pm', 'list', 'packages', '-f'
        ])
        
        if code != 0 or not stdout.strip():
            return apps
        
        # Parse package list
        for line in stdout.strip().split('\n'):
            if not line.startswith('package:'):
                continue
            
            # Format: package:/path/to/apk=com.package.name
            parts = line.replace('package:', '').split('=')
            if len(parts) != 2:
                continue
            
            apk_path = parts[0]
            package_name = parts[1]
            
            # Get detailed app info
            app_info = self._get_app_details(package_name, apk_path)
            if app_info:
                apps.append(app_info)
        
        # Sort by package name
        apps.sort(key=lambda x: x.get("package_name", ""))
        
        return apps

    def _get_app_details(self, package_name: str, apk_path: str) -> Dict:
        """Get detailed information for a specific app"""
        app_info = {
            "package_name": package_name,
            "apk_path": apk_path,
            "version_name": "Unknown",
            "version_code": "Unknown",
            "install_date": "Unknown",
            "update_date": "Unknown",
            "permissions": [],
            "system_app": "/system/" in apk_path,
            "extracted_at": datetime.utcnow().isoformat() + "Z"
        }
        
        # Get package dump info
        stdout, _, code = self.adb.run_command([
            'shell', 'dumpsys', 'package', package_name
        ])
        
        if code == 0 and stdout:
            lines = stdout.split('\n')
            
            for line in lines:
                line = line.strip()
                
                # Version info
                if "versionName=" in line:
                    app_info["version_name"] = line.split("versionName=")[1].split()[0]
                elif "versionCode=" in line:
                    match = re.search(r'versionCode=(\d+)', line)
                    if match:
                        app_info["version_code"] = match.group(1)
                
                # Install dates
                elif "firstInstallTime=" in line:
                    app_info["install_date"] = line.split("firstInstallTime=")[1].strip()
                elif "lastUpdateTime=" in line:
                    app_info["update_date"] = line.split("lastUpdateTime=")[1].strip()
                
                # Permissions
                elif "permission" in line.lower() and "." in line:
                    permission = self._extract_permission_from_line(line)
                    if permission and permission not in app_info["permissions"]:
                        app_info["permissions"].append(permission)
        
        return app_info

    def _extract_permission_from_line(self, line: str) -> str:
        """Extract permission name from dumpsys line"""
        # Look for android.permission.* or com.* permissions
        match = re.search(r'(android\.permission\.\w+|com\.\w+\.\w+\.\w+)', line)
        if match:
            return match.group(1)
        return None

    def _analyze_permissions(self, apps: List[Dict]) -> Dict:
        """Analyze permissions across all apps"""
        stats = {
            "total_permissions": 0,
            "unique_permissions": set(),
            "dangerous_permissions": {},
            "most_permissive_apps": []
        }
        
        # Dangerous permissions to flag
        dangerous = [
            "android.permission.READ_CONTACTS",
            "android.permission.WRITE_CONTACTS",
            "android.permission.READ_SMS",
            "android.permission.SEND_SMS",
            "android.permission.READ_CALL_LOG",
            "android.permission.WRITE_CALL_LOG",
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE"
        ]
        
        for app in apps:
            perms = app.get("permissions", [])
            stats["total_permissions"] += len(perms)
            
            for perm in perms:
                stats["unique_permissions"].add(perm)
                
                # Track dangerous permissions
                if perm in dangerous:
                    if perm not in stats["dangerous_permissions"]:
                        stats["dangerous_permissions"][perm] = []
                    stats["dangerous_permissions"][perm].append(app["package_name"])
        
        # Convert set to list for JSON serialization
        stats["unique_permissions"] = list(stats["unique_permissions"])
        stats["total_unique_permissions"] = len(stats["unique_permissions"])
        
        # Find most permissive apps
        app_perm_counts = [(app["package_name"], len(app.get("permissions", []))) 
                          for app in apps]
        app_perm_counts.sort(key=lambda x: x[1], reverse=True)
        stats["most_permissive_apps"] = app_perm_counts[:10]
        
        return stats

    def _extract_usage_stats(self) -> Dict:
        """Extract app usage statistics"""
        usage_stats = {
            "apps": [],
            "errors": []
        }
        
        try:
            stdout, _, code = self.adb.run_command([
                'shell', 'dumpsys', 'usagestats'
            ])
            
            if code == 0 and stdout:
                # Parse usage stats
                current_package = None
                
                for line in stdout.split('\n'):
                    line = line.strip()
                    
                    # Look for package names
                    if "package=" in line:
                        match = re.search(r'package=([^\s]+)', line)
                        if match:
                            current_package = match.group(1)
                    
                    # Look for usage times
                    if current_package and "lastTimeUsed=" in line:
                        match = re.search(r'lastTimeUsed=(\d+)', line)
                        if match:
                            timestamp = int(match.group(1))
                            usage_stats["apps"].append({
                                "package": current_package,
                                "last_used_timestamp": timestamp,
                                "last_used": self._format_timestamp(timestamp)
                            })
                            current_package = None
        
        except Exception as e:
            usage_stats["errors"].append(str(e))
        
        return usage_stats

    def _extract_apks(self, apps: List[Dict]):
        """Extract APK files from device"""
        if not apps:
            return
            
        self.apk_dir.mkdir(parents=True, exist_ok=True)
        
        for app in apps:
            try:
                package_name = app["package_name"]
                apk_path = app["apk_path"]
                
                # Create safe filename
                safe_name = package_name.replace(".", "_")
                local_apk = self.apk_dir / f"{safe_name}.apk"
                
                # Pull APK
                self.adb.pull_file(apk_path, str(local_apk))
                
                # Hash APK
                sha256 = self.hasher.hash_file(str(local_apk), "sha256")
                
                self.session.register_evidence(
                    source_path=apk_path,
                    local_path=str(local_apk),
                    sha256=sha256,
                    size=local_apk.stat().st_size
                )
                
                app["apk_extracted"] = True
                app["apk_sha256"] = sha256
                
            except Exception as e:
                app["apk_extraction_error"] = str(e)

    def _format_timestamp(self, timestamp_ms: int) -> str:
        """Convert timestamp to ISO format"""
        try:
            dt = datetime.fromtimestamp(timestamp_ms / 1000.0)
            return dt.isoformat()
        except:
            return "Invalid"

    def _create_detailed_report(self, results: Dict):
        """Create detailed applications report"""
        report_file = self.output_dir / "applications_report.txt"
        
        with report_file.open("w", encoding="utf-8") as f:
            f.write("=" * 80 + "\n")
            f.write("INSTALLED APPLICATIONS REPORT\n")
            f.write("=" * 80 + "\n\n")
            
            # Summary
            f.write("SUMMARY:\n")
            f.write("-" * 80 + "\n")
            f.write(f"Total Applications: {results['total_apps']}\n")
            f.write(f"User Apps: {results['user_apps']}\n")
            f.write(f"System Apps: {results['system_apps']}\n")
            f.write(f"Total Permissions: {results['statistics'].get('total_permissions', 0)}\n")
            f.write(f"Unique Permissions: {results['statistics'].get('total_unique_permissions', 0)}\n\n")
            
            # Most permissive apps
            f.write("MOST PERMISSIVE APPS (Top 10):\n")
            f.write("-" * 80 + "\n")
            for package, count in results['statistics'].get('most_permissive_apps', []):
                f.write(f"{package:50} : {count} permissions\n")
            f.write("\n")
            
            # Dangerous permissions
            f.write("DANGEROUS PERMISSIONS USAGE:\n")
            f.write("-" * 80 + "\n")
            for perm, apps in results['statistics'].get('dangerous_permissions', {}).items():
                f.write(f"\n{perm}:\n")
                for app in apps[:5]:  # Show top 5
                    f.write(f"  - {app}\n")
                if len(apps) > 5:
                    f.write(f"  ... and {len(apps) - 5} more\n")
            f.write("\n")
            
            # Detailed app list
            f.write("=" * 80 + "\n")
            f.write("DETAILED APPLICATION LIST:\n")
            f.write("=" * 80 + "\n\n")
            
            for idx, app in enumerate(results['applications'], 1):
                f.write(f"{idx}. {app['package_name']}\n")
                f.write(f"   Version: {app['version_name']} (code: {app['version_code']})\n")
                f.write(f"   Type: {'System' if app['system_app'] else 'User'}\n")
                f.write(f"   Installed: {app['install_date']}\n")
                f.write(f"   Last Updated: {app['update_date']}\n")
                f.write(f"   APK Path: {app['apk_path']}\n")
                f.write(f"   Permissions: {len(app.get('permissions', []))}\n")
                f.write("\n")

    def _create_permissions_report(self, apps: List[Dict]):
        """Create detailed permissions analysis report"""
        report_file = self.output_dir / "permissions_analysis.txt"
        
        with report_file.open("w", encoding="utf-8") as f:
            f.write("=" * 80 + "\n")
            f.write("PERMISSIONS ANALYSIS REPORT\n")
            f.write("=" * 80 + "\n\n")
            
            for app in apps:
                if not app.get("permissions"):
                    continue
                
                f.write(f"Package: {app['package_name']}\n")
                f.write(f"Version: {app['version_name']}\n")
                f.write(f"Permissions ({len(app['permissions'])}):\n")
                
                for perm in sorted(app['permissions']):
                    f.write(f"  - {perm}\n")
                
                f.write("\n" + "-" * 80 + "\n\n")