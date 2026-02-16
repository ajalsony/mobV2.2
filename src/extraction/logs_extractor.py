"""
Logs Extractor for Android Forensics
Extracts system logs, app logs, and dumpsys information
Place this in: src/extraction/logs_extractor.py
"""

from pathlib import Path
from typing import Dict, List
from datetime import datetime
import json
import re


class LogsExtractor:
    """
    Extracts system and application logs from Android devices.
    Includes logcat, dumpsys for all services, and app-specific information.
    """

    def __init__(self, adb, session, hasher):
        self.adb = adb
        self.session = session
        self.hasher = hasher
        self.output_dir = self.session.get_session_path() / "logs"
        
        # Create subdirectories
        self.logcat_dir = self.output_dir / "logcat"
        self.dumpsys_dir = self.output_dir / "dumpsys"
        self.app_logs_dir = self.output_dir / "app_logs"
        
        self.logcat_dir = self.output_dir / "logcat"
        self.dumpsys_dir = self.output_dir / "dumpsys"
        self.app_logs_dir = self.output_dir / "app_logs"

    def extract_all(self) -> Dict:
        """Extract all available logs"""
        results = {
            "success": False,
            "logcat": {},
            "dumpsys_services": {},
            "app_logs": {},
            "statistics": {},
            "errors": [],
            "extracted_at": datetime.utcnow().isoformat() + "Z"
        }

        try:
            self._print_progress("Extracting System Logs...")
            
            # 1. Extract logcat (system logs)
            results["logcat"] = self._extract_logcat()
            
            # 2. Extract dumpsys (all system services)
            results["dumpsys_services"] = self._extract_dumpsys_all()
            
            # 3. Extract app-specific logs
            results["app_logs"] = self._extract_app_logs()
            
            # 4. Generate statistics
            results["statistics"] = self._generate_statistics(results)
            
            # Save master index
            self._save_index(results)
            
            # Create summary report
            self._create_summary_report(results)
            
            results["success"] = True
            
        except Exception as e:
            results["errors"].append(f"Logs extraction failed: {str(e)}")
        
        return results

    def _extract_logcat(self) -> Dict:
        """Extract logcat system logs"""
        self._print_progress("  → Extracting logcat...")
        
        logcat_results = {
            "files": [],
            "total_lines": 0,
            "errors": []
        }
        
        log_types = {
            "main": "Main system log",
            "system": "System log",
            "events": "Event log",
            "radio": "Radio/telephony log",
            "crash": "Crash log"
        }
        
        for log_type, description in log_types.items():
            try:
                self._print_progress(f"    • {description}...")
                
                # Get logcat for specific buffer
                stdout, stderr, code = self.adb.run_command([
                    'logcat', '-b', log_type, '-d', '-v', 'threadtime'
                ], timeout=60)
                
                if code == 0 and stdout.strip():
                    # Create directory
                    self.logcat_dir.mkdir(parents=True, exist_ok=True)
                    
                    # Save log file
                    log_file = self.logcat_dir / f"logcat_{log_type}.txt"
                    
                    with log_file.open("w", encoding="utf-8", errors="ignore") as f:
                        f.write(f"Logcat Buffer: {log_type}\n")
                        f.write(f"Description: {description}\n")
                        f.write(f"Extracted: {datetime.utcnow().isoformat()}Z\n")
                        f.write("=" * 80 + "\n\n")
                        f.write(stdout)
                    
                    # Count lines
                    line_count = len(stdout.split('\n'))
                    logcat_results["total_lines"] += line_count
                    
                    # Hash and register
                    sha256 = self.hasher.hash_file(str(log_file), "sha256")
                    
                    self.session.register_evidence(
                        source_path=f"logcat://{log_type}",
                        local_path=str(log_file),
                        sha256=sha256,
                        size=log_file.stat().st_size
                    )
                    
                    logcat_results["files"].append({
                        "type": log_type,
                        "description": description,
                        "file": str(log_file),
                        "lines": line_count,
                        "size": log_file.stat().st_size,
                        "sha256": sha256
                    })
                    
            except Exception as e:
                logcat_results["errors"].append(f"{log_type}: {str(e)}")
        
        return logcat_results

    def _extract_dumpsys_all(self) -> Dict:
        """Extract dumpsys for all system services"""
        self._print_progress("  → Extracting dumpsys (system services)...")
        
        dumpsys_results = {
            "services": [],
            "total_services": 0,
            "errors": []
        }
        
        # Get list of all services
        stdout, _, code = self.adb.run_command(['shell', 'dumpsys', '-l'])
        
        if code != 0 or not stdout.strip():
            dumpsys_results["errors"].append("Could not list services")
            return dumpsys_results
        
        services = [s.strip() for s in stdout.split('\n') if s.strip()]
        dumpsys_results["total_services"] = len(services)
        
        # Important services for forensics
        priority_services = [
            "activity", "package", "battery", "batterystats", "connectivity",
            "wifi", "bluetooth_manager", "telephony.registry", "location",
            "notification", "usagestats", "deviceidle", "power", "alarm",
            "account", "netpolicy", "netstats", "diskstats", "procstats",
            "meminfo", "cpuinfo", "dbinfo", "appops", "permission"
        ]
        
        # Extract priority services first
        self._print_progress(f"    • Extracting {len(priority_services)} priority services...")
        
        for service in priority_services:
            if service in services:
                self._extract_single_dumpsys(service, dumpsys_results)
        
        # Extract remaining services
        remaining = [s for s in services if s not in priority_services]
        self._print_progress(f"    • Extracting {len(remaining)} additional services...")
        
        for service in remaining[:50]:  # Limit to avoid excessive data
            self._extract_single_dumpsys(service, dumpsys_results)
        
        return dumpsys_results

    def _extract_single_dumpsys(self, service: str, results: Dict):
        """Extract dumpsys for a single service"""
        try:
            stdout, stderr, code = self.adb.run_command([
                'shell', 'dumpsys', service
            ], timeout=30)
            
            if code == 0 and stdout.strip():
                # Create directory
                self.dumpsys_dir.mkdir(parents=True, exist_ok=True)
                
                # Save service dump
                safe_name = service.replace("/", "_").replace(".", "_")
                dump_file = self.dumpsys_dir / f"dumpsys_{safe_name}.txt"
                
                with dump_file.open("w", encoding="utf-8", errors="ignore") as f:
                    f.write(f"Service: {service}\n")
                    f.write(f"Extracted: {datetime.utcnow().isoformat()}Z\n")
                    f.write("=" * 80 + "\n\n")
                    f.write(stdout)
                
                # Hash and register
                sha256 = self.hasher.hash_file(str(dump_file), "sha256")
                
                self.session.register_evidence(
                    source_path=f"dumpsys://{service}",
                    local_path=str(dump_file),
                    sha256=sha256,
                    size=dump_file.stat().st_size
                )
                
                results["services"].append({
                    "service": service,
                    "file": str(dump_file),
                    "size": dump_file.stat().st_size,
                    "sha256": sha256
                })
                
        except Exception as e:
            results["errors"].append(f"{service}: {str(e)}")

    def _extract_app_logs(self) -> Dict:
        """Extract app-specific information"""
        self._print_progress("  → Extracting app-specific logs...")
        
        app_logs = {
            "apps": [],
            "errors": []
        }
        
        # Get list of installed packages
        stdout, _, code = self.adb.run_command([
            'shell', 'pm', 'list', 'packages'
        ])
        
        if code != 0:
            return app_logs
        
        packages = [line.replace('package:', '').strip() 
                   for line in stdout.split('\n') if line.startswith('package:')]
        
        # Extract info for each package (limit to user apps)
        user_packages = [p for p in packages if not p.startswith('com.android.') 
                        and not p.startswith('com.google.android.')]
        
        self._print_progress(f"    • Analyzing {len(user_packages)} user apps...")
        
        for package in user_packages[:100]:  # Limit to avoid excessive time
            try:
                # Get package dump (contains permissions, activities, etc.)
                stdout, _, code = self.adb.run_command([
                    'shell', 'dumpsys', 'package', package
                ], timeout=15)
                
                if code == 0 and stdout.strip():
                    # Create directory
                    self.app_logs_dir.mkdir(parents=True, exist_ok=True)
                    
                    safe_name = package.replace(".", "_")
                    app_file = self.app_logs_dir / f"app_{safe_name}.txt"
                    
                    with app_file.open("w", encoding="utf-8", errors="ignore") as f:
                        f.write(f"Package: {package}\n")
                        f.write(f"Extracted: {datetime.utcnow().isoformat()}Z\n")
                        f.write("=" * 80 + "\n\n")
                        f.write(stdout)
                    
                    # Parse key information
                    app_info = self._parse_app_dump(stdout, package)
                    app_info["log_file"] = str(app_file)
                    
                    # Hash and register
                    sha256 = self.hasher.hash_file(str(app_file), "sha256")
                    
                    self.session.register_evidence(
                        source_path=f"package://{package}",
                        local_path=str(app_file),
                        sha256=sha256,
                        size=app_file.stat().st_size
                    )
                    
                    app_logs["apps"].append(app_info)
                    
            except Exception as e:
                app_logs["errors"].append(f"{package}: {str(e)}")
        
        return app_logs

    def _parse_app_dump(self, dump: str, package: str) -> Dict:
        """Parse key information from app dump"""
        info = {
            "package": package,
            "version_name": "Unknown",
            "version_code": "Unknown",
            "install_time": "Unknown",
            "update_time": "Unknown",
            "data_dir": "Unknown",
            "permissions": []
        }
        
        for line in dump.split('\n'):
            line = line.strip()
            
            if "versionName=" in line:
                info["version_name"] = line.split("versionName=")[1].split()[0]
            elif "versionCode=" in line:
                match = re.search(r'versionCode=(\d+)', line)
                if match:
                    info["version_code"] = match.group(1)
            elif "firstInstallTime=" in line:
                info["install_time"] = line.split("firstInstallTime=")[1].strip()
            elif "lastUpdateTime=" in line:
                info["update_time"] = line.split("lastUpdateTime=")[1].strip()
            elif "dataDir=" in line:
                info["data_dir"] = line.split("dataDir=")[1].strip()
            elif "android.permission." in line:
                match = re.search(r'(android\.permission\.\w+)', line)
                if match and match.group(1) not in info["permissions"]:
                    info["permissions"].append(match.group(1))
        
        return info

    def _generate_statistics(self, results: Dict) -> Dict:
        """Generate statistics from extracted logs"""
        stats = {
            "logcat": {
                "buffers_extracted": len(results["logcat"].get("files", [])),
                "total_lines": results["logcat"].get("total_lines", 0),
                "total_size": sum(f["size"] for f in results["logcat"].get("files", []))
            },
            "dumpsys": {
                "services_extracted": len(results["dumpsys_services"].get("services", [])),
                "total_services": results["dumpsys_services"].get("total_services", 0),
                "total_size": sum(s["size"] for s in results["dumpsys_services"].get("services", []))
            },
            "app_logs": {
                "apps_extracted": len(results["app_logs"].get("apps", [])),
                "total_size": sum(
                    Path(a["log_file"]).stat().st_size 
                    for a in results["app_logs"].get("apps", [])
                    if Path(a["log_file"]).exists()
                )
            }
        }
        
        return stats

    def _save_index(self, results: Dict):
        """Save master index of all logs"""
        # Ensure output dir exists (in case nothing else was extracted)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        index_file = self.output_dir / "logs_index.json"
        
        with index_file.open("w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        
        # Hash and register
        sha256 = self.hasher.hash_file(str(index_file), "sha256")
        
        self.session.register_evidence(
            source_path="logs://index",
            local_path=str(index_file),
            sha256=sha256,
            size=index_file.stat().st_size
        )

    def _create_summary_report(self, results: Dict):
        """Create human-readable summary report"""
        report_file = self.output_dir / "logs_summary.txt"
        
        with report_file.open("w", encoding="utf-8") as f:
            f.write("=" * 80 + "\n")
            f.write("SYSTEM AND APPLICATION LOGS EXTRACTION REPORT\n")
            f.write("=" * 80 + "\n\n")
            
            # Logcat summary
            f.write("LOGCAT (SYSTEM LOGS):\n")
            f.write("-" * 80 + "\n")
            stats = results["statistics"]["logcat"]
            f.write(f"Buffers Extracted: {stats['buffers_extracted']}\n")
            f.write(f"Total Lines: {stats['total_lines']:,}\n")
            f.write(f"Total Size: {stats['total_size']:,} bytes "
                   f"({stats['total_size'] / (1024*1024):.2f} MB)\n\n")
            
            if results["logcat"].get("files"):
                f.write("Log Buffers:\n")
                for log in results["logcat"]["files"]:
                    f.write(f"  • {log['type']:10} - {log['description']:20} "
                           f"({log['lines']:,} lines)\n")
                f.write("\n")
            
            # Dumpsys summary
            f.write("DUMPSYS (SYSTEM SERVICES):\n")
            f.write("-" * 80 + "\n")
            stats = results["statistics"]["dumpsys"]
            f.write(f"Services Extracted: {stats['services_extracted']} / "
                   f"{stats['total_services']}\n")
            f.write(f"Total Size: {stats['total_size']:,} bytes "
                   f"({stats['total_size'] / (1024*1024):.2f} MB)\n\n")
            
            # App logs summary
            f.write("APPLICATION LOGS:\n")
            f.write("-" * 80 + "\n")
            stats = results["statistics"]["app_logs"]
            f.write(f"Apps Analyzed: {stats['apps_extracted']}\n")
            f.write(f"Total Size: {stats['total_size']:,} bytes "
                   f"({stats['total_size'] / (1024*1024):.2f} MB)\n\n")
            
            # Top apps by permissions
            if results["app_logs"].get("apps"):
                f.write("Top Apps by Permissions (First 10):\n")
                apps_sorted = sorted(
                    results["app_logs"]["apps"],
                    key=lambda x: len(x.get("permissions", [])),
                    reverse=True
                )[:10]
                
                for app in apps_sorted:
                    f.write(f"  • {app['package']:40} : "
                           f"{len(app.get('permissions', []))} permissions\n")
                f.write("\n")
            
            # Errors
            total_errors = (len(results["logcat"].get("errors", [])) +
                          len(results["dumpsys_services"].get("errors", [])) +
                          len(results["app_logs"].get("errors", [])))
            
            if total_errors > 0:
                f.write("ERRORS:\n")
                f.write("-" * 80 + "\n")
                f.write(f"Total Errors: {total_errors}\n")
                f.write("(See logs_index.json for details)\n\n")
            
            f.write("=" * 80 + "\n")
            f.write("All log files stored in:\n")
            f.write(f"  Logcat:  {self.logcat_dir}\n")
            f.write(f"  Dumpsys: {self.dumpsys_dir}\n")
            f.write(f"  Apps:    {self.app_logs_dir}\n")

    def _print_progress(self, message: str):
        """Print progress message"""
        print(message)