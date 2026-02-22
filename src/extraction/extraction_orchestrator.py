"""
Extraction Orchestrator - Coordinates all forensic extraction modules
Place this in: src/extraction/extraction_orchestrator.py
"""

from pathlib import Path
from typing import Dict, Callable, Optional
from datetime import datetime
import json

from core.adb_handler import ADBHandler
from core.hash_manager import HashManager
from core.session_manager import SessionManager

# Import all extractors
from extraction.contacts_extractor import ContactsExtractor
from extraction.call_logs_extractor import CallLogsExtractor
from extraction.sms_extractor import SMSExtractor
from extraction.system_info_extractor import SystemInfoExtractor
from extraction.apps_extractor import AppsExtractor
from extraction.calendar_extractor import CalendarExtractor
from extraction.whatsapp_extractor import WhatsAppExtractor
from extraction.file_extractor import FileExtractor
from extraction.hidden_artifacts_extractor import HiddenArtifactsExtractor
from extraction.rooted_extractor import RootedExtractor


class ExtractionOrchestrator:
    """
    Main orchestrator for forensic data extraction.
    Coordinates all extraction modules and generates comprehensive reports.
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
        
        # Initialize all extractors
        self.extractors = {
            "system_info": SystemInfoExtractor(adb, session, hasher),
            "contacts": ContactsExtractor(adb, session, hasher),
            "call_logs": CallLogsExtractor(adb, session, hasher),
            "sms": SMSExtractor(adb, session, hasher),
            "calendar": CalendarExtractor(adb, session, hasher),
            "apps": AppsExtractor(adb, session, hasher),
            "whatsapp": WhatsAppExtractor(adb, session, hasher),
            "files": FileExtractor(adb, hasher, session, progress_callback),
            "hidden_artifacts": HiddenArtifactsExtractor(adb, session, hasher),
            "rooted": RootedExtractor(adb, session, hasher)
        }

    def extract_all(self, extract_apks: bool = False) -> Dict:
        """
        Run all available extractors.
        
        Args:
            extract_apks: Whether to extract APK files (can be large)
        
        Returns:
            Dictionary containing all extraction results
        """
        self.progress("=" * 80)
        self.progress("STARTING COMPREHENSIVE FORENSIC EXTRACTION")
        self.progress("=" * 80)
        
        results = {
            "started_at": datetime.utcnow().isoformat() + "Z",
            "device_id": self.adb.current_device,
            "session_id": self.session.session_id,
            "extractions": {},
            "summary": {},
            "errors": []
        }
        
        # Define extraction order (system info first, files last)
        extraction_order = [
            ("system_info", "System Information", {}),
            ("contacts", "Contacts", {}),
            ("call_logs", "Call Logs", {}),
            ("sms", "SMS Messages", {}),
            ("calendar", "Calendar Events", {}),
            ("apps", "Installed Applications", {"extract_apks": extract_apks}),
            ("whatsapp", "WhatsApp Data", {}),
            ("rooted", "Rooted Data (System/Apps)", {}),
            ("hidden_artifacts", "Hidden Artifacts", {}),
            ("files", "Media Files", {})
        ]
        
        # Execute extractors
        for extractor_key, display_name, params in extraction_order:
            try:
                self.progress(f"\n[*] Extracting {display_name}...")
                
                extractor = self.extractors[extractor_key]
                
                # Call extract_all with appropriate parameters
                if extractor_key == 'rooted':
                     extraction_result = extractor.extract_all(progress_callback=self.progress)
                elif params:
                    extraction_result = extractor.extract_all(**params)
                else:
                    extraction_result = extractor.extract_all()
                
                results["extractions"][extractor_key] = extraction_result
                
                if extraction_result.get("success"):
                    self.progress(f"[✓] {display_name} extraction completed")
                else:
                    self.progress(f"[!] {display_name} extraction completed with warnings")
                
                # Add to summary
                self._update_summary(results["summary"], extractor_key, extraction_result)
                
            except Exception as e:
                error_msg = f"[✗] {display_name} extraction failed: {str(e)}"
                self.progress(error_msg)
                results["errors"].append(error_msg)
                results["extractions"][extractor_key] = {
                    "success": False,
                    "error": str(e)
                }
        
        results["completed_at"] = datetime.utcnow().isoformat() + "Z"
        
        # Save master results file
        self._save_master_results(results)
        
        # Generate comprehensive report
        self._generate_master_report(results)
        
        self.progress("\n" + "=" * 80)
        self.progress("EXTRACTION COMPLETE")
        self.progress("=" * 80)
        
        return results

    def extract_specific(self, extractors: list, **kwargs) -> Dict:
        """
        Run only specific extractors.
        
        Args:
            extractors: List of extractor keys to run
            **kwargs: Additional parameters for extractors
        
        Returns:
            Dictionary containing extraction results
        """
        results = {
            "started_at": datetime.utcnow().isoformat() + "Z",
            "device_id": self.adb.current_device,
            "session_id": self.session.session_id,
            "extractions": {},
            "summary": {},
            "errors": []
        }
        
        for extractor_key in extractors:
            try:
                self.progress(f"\n[*] Extracting {extractor_key}...")
                
                if extractor_key.startswith("rooted"):
                    extractor = self.extractors["rooted"]
                    cat = ["all"] if extractor_key == "rooted" else [extractor_key.replace("rooted_", "")]
                    extraction_result = extractor.extract_all(progress_callback=self.progress, categories=cat)
                elif extractor_key in self.extractors:
                    extractor = self.extractors[extractor_key]
                    if kwargs:
                        extraction_result = extractor.extract_all(**kwargs)
                    else:
                        extraction_result = extractor.extract_all()
                else:
                    self.progress(f"[!] Unknown extractor: {extractor_key}")
                    continue
                
                results["extractions"][extractor_key] = extraction_result
                
                if extraction_result.get("success"):
                    self.progress(f"[✓] {extractor_key} extraction completed")
                
                self._update_summary(results["summary"], extractor_key, extraction_result)
                
            except Exception as e:
                error_msg = f"[✗] {extractor_key} extraction failed: {str(e)}"
                self.progress(error_msg)
                results["errors"].append(error_msg)
        
        results["completed_at"] = datetime.utcnow().isoformat() + "Z"
        
        return results

    def _update_summary(self, summary: Dict, extractor_key: str, result: Dict):
        """Update the summary with extraction results"""
        # Extract key metrics from each extractor
        if extractor_key == "contacts":
            summary["total_contacts"] = result.get("total_contacts", 0)
        
        elif extractor_key == "call_logs":
            summary["total_calls"] = result.get("total_calls", 0)
        
        elif extractor_key == "sms":
            summary["total_sms"] = result.get("total_messages", 0)
        
        elif extractor_key == "calendar":
            summary["total_calendar_events"] = result.get("total_events", 0)
        
        elif extractor_key == "apps":
            summary["total_apps"] = result.get("total_apps", 0)
            summary["user_apps"] = result.get("user_apps", 0)
            summary["system_apps"] = result.get("system_apps", 0)
        
        elif extractor_key == "whatsapp":
            extracted = result.get("extracted", [])
            summary["whatsapp_files"] = len(extracted)
        
        elif extractor_key == "files":
            summary["media_files"] = result.get("files_extracted", 0)
            summary["media_size_mb"] = result.get("total_size", 0) / (1024 * 1024)

    def _save_master_results(self, results: Dict):
        """Save master results JSON file"""
        output_file = self.session.get_session_path() / "extraction_results.json"
        
        with output_file.open("w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        
        # Hash the results file
        sha256 = self.hasher.hash_file(str(output_file), "sha256")
        
        self.session.register_evidence(
            source_path="master://extraction_results",
            local_path=str(output_file),
            sha256=sha256,
            size=output_file.stat().st_size
        )

    def _generate_master_report(self, results: Dict):
        """Generate comprehensive master report"""
        report_file = self.session.get_session_path() / "FORENSIC_REPORT.txt"
        
        with report_file.open("w", encoding="utf-8") as f:
            # Header
            f.write("=" * 80 + "\n")
            f.write("MOBILE FORENSIC EXTRACTION REPORT\n")
            f.write("=" * 80 + "\n\n")
            
            # Case Information
            f.write("CASE INFORMATION:\n")
            f.write("-" * 80 + "\n")
            f.write(f"Session ID: {results['session_id']}\n")
            f.write(f"Device ID: {results['device_id']}\n")
            f.write(f"Extraction Started: {results['started_at']}\n")
            f.write(f"Extraction Completed: {results['completed_at']}\n")
            f.write(f"Examiner: [To be filled]\n")
            f.write(f"Case Number: [To be filled]\n\n")
            
            # Device Information
            device_info = results["extractions"].get("system_info", {}).get("device_info", {})
            if device_info:
                f.write("DEVICE INFORMATION:\n")
                f.write("-" * 80 + "\n")
                for key, value in device_info.items():
                    f.write(f"{key:25}: {value}\n")
                f.write("\n")
            
            # Extraction Summary
            f.write("EXTRACTION SUMMARY:\n")
            f.write("-" * 80 + "\n")
            summary = results.get("summary", {})
            
            if "total_contacts" in summary:
                f.write(f"Contacts Extracted: {summary['total_contacts']}\n")
            if "total_calls" in summary:
                f.write(f"Call Logs Extracted: {summary['total_calls']}\n")
            if "total_sms" in summary:
                f.write(f"SMS Messages Extracted: {summary['total_sms']}\n")
            if "total_calendar_events" in summary:
                f.write(f"Calendar Events Extracted: {summary['total_calendar_events']}\n")
            if "total_apps" in summary:
                f.write(f"Applications Found: {summary['total_apps']} "
                       f"({summary['user_apps']} user, {summary['system_apps']} system)\n")
            if "whatsapp_files" in summary:
                f.write(f"WhatsApp Files Extracted: {summary['whatsapp_files']}\n")
            if "media_files" in summary:
                f.write(f"Media Files Extracted: {summary['media_files']} "
                       f"({summary['media_size_mb']:.2f} MB)\n")
            f.write("\n")
            
            # Module Status
            f.write("EXTRACTION MODULES:\n")
            f.write("-" * 80 + "\n")
            for module, result in results["extractions"].items():
                status = "✓ SUCCESS" if result.get("success") else "✗ FAILED"
                f.write(f"{module:25}: {status}\n")
            f.write("\n")
            
            # Errors
            if results["errors"]:
                f.write("ERRORS AND WARNINGS:\n")
                f.write("-" * 80 + "\n")
                for error in results["errors"]:
                    f.write(f"- {error}\n")
                f.write("\n")
            
            # Evidence Chain of Custody
            f.write("EVIDENCE FILES:\n")
            f.write("-" * 80 + "\n")
            f.write(f"All extracted evidence is stored in:\n")
            f.write(f"  {self.session.get_session_path()}\n\n")
            f.write(f"Evidence log available at:\n")
            f.write(f"  {self.session.get_session_path() / 'evidence_log.json'}\n\n")
            
            # Footer
            f.write("=" * 80 + "\n")
            f.write("END OF REPORT\n")
            f.write("=" * 80 + "\n")
            
            f.write("\nNote: This is an automated forensic extraction report.\n")
            f.write("All data has been hashed and logged for chain of custody.\n")
            f.write("Refer to individual module reports for detailed information.\n")