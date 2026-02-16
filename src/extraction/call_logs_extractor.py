"""
Call Logs Extractor for Android Forensics
Extracts call history via ADB content provider
"""

from pathlib import Path
from typing import Dict, List
from datetime import datetime
import json
import re


class CallLogsExtractor:
    """
    Extracts call logs from Android devices using ADB.
    Includes call type, duration, timestamps, and contact info.
    """

    CALL_TYPES = {
        "1": "Incoming",
        "2": "Outgoing",
        "3": "Missed",
        "4": "Voicemail",
        "5": "Rejected",
        "6": "Blocked",
        "7": "Answered Externally"
    }

    def __init__(self, adb, session, hasher):
        self.adb = adb
        self.session = session
        self.hasher = hasher
        self.output_dir = self.session.get_session_path() / "call_logs"

    def extract_all(self) -> Dict:
        """Extract all call logs"""
        results = {
            "success": False,
            "call_logs": [],
            "total_calls": 0,
            "statistics": {},
            "errors": [],
            "extracted_at": datetime.utcnow().isoformat() + "Z"
        }

        try:
            # Extract call logs
            call_logs = self._extract_call_logs()
            results["call_logs"] = call_logs
            results["total_calls"] = len(call_logs)
            
            # Generate statistics
            results["statistics"] = self._generate_statistics(call_logs)
            
            # Create output directory
            self.output_dir.mkdir(parents=True, exist_ok=True)
            
            # Save to JSON
            output_file = self.output_dir / "call_logs.json"
            with output_file.open("w", encoding="utf-8") as f:
                json.dump({
                    "call_logs": call_logs,
                    "statistics": results["statistics"]
                }, f, indent=2, ensure_ascii=False)
            
            # Hash for evidence
            sha256 = self.hasher.hash_file(str(output_file), "sha256")
            
            self.session.register_evidence(
                source_path="content://call_log/calls",
                local_path=str(output_file),
                sha256=sha256,
                size=output_file.stat().st_size
            )
            
            results["success"] = True
            
            # Create reports
            self._create_detailed_report(call_logs, results["statistics"])
            self._create_timeline(call_logs)
            
        except Exception as e:
            results["errors"].append(f"Extraction failed: {str(e)}")
        
        return results

    def _extract_call_logs(self) -> List[Dict]:
        """Query call logs using content provider"""
        call_logs = []
        
        stdout, stderr, code = self.adb.run_command([
            'shell',
            'content', 'query',
            '--uri', 'content://call_log/calls',
            '--projection', 'number:name:date:duration:type:_id'
        ])
        
        if code != 0 or not stdout.strip():
            return call_logs
        
        # Parse output
        for line in stdout.strip().split('\n'):
            if not line.strip() or line.startswith('Row:'):
                continue
            
            call_data = self._parse_call_log_line(line)
            if call_data:
                call_logs.append(call_data)
        
        # Sort by date (newest first)
        call_logs.sort(key=lambda x: x.get("timestamp", 0), reverse=True)
        
        return call_logs

    def _parse_call_log_line(self, line: str) -> Dict:
        """Parse a single call log line"""
        data = {}
        
        # Extract key=value pairs
        matches = re.findall(r'(\w+)=([^,]*?)(?:,\s*\w+=|$)', line)
        
        for key, value in matches:
            data[key] = value.strip()
        
        if not data:
            return None
        
        # Process and format
        call_log = {
            "call_id": data.get("_id", ""),
            "number": data.get("number", "Unknown"),
            "name": data.get("name", "Unknown"),
            "call_type": self.CALL_TYPES.get(data.get("type", ""), "Unknown"),
            "duration_seconds": int(data.get("duration", 0)),
            "duration_formatted": self._format_duration(int(data.get("duration", 0))),
            "timestamp": int(data.get("date", 0)),
            "datetime": self._format_timestamp(int(data.get("date", 0))),
            "extracted_at": datetime.utcnow().isoformat() + "Z"
        }
        
        return call_log

    def _format_duration(self, seconds: int) -> str:
        """Format duration in human-readable format"""
        if seconds == 0:
            return "0s"
        
        hours = seconds // 3600
        minutes = (seconds % 3600) // 60
        secs = seconds % 60
        
        parts = []
        if hours > 0:
            parts.append(f"{hours}h")
        if minutes > 0:
            parts.append(f"{minutes}m")
        if secs > 0 or not parts:
            parts.append(f"{secs}s")
        
        return " ".join(parts)

    def _format_timestamp(self, timestamp_ms: int) -> str:
        """Convert timestamp to ISO format"""
        if timestamp_ms == 0:
            return "Unknown"
        try:
            dt = datetime.fromtimestamp(timestamp_ms / 1000.0)
            return dt.isoformat()
        except:
            return "Invalid"

    def _generate_statistics(self, call_logs: List[Dict]) -> Dict:
        """Generate statistical analysis of call logs"""
        stats = {
            "total_calls": len(call_logs),
            "by_type": {},
            "by_contact": {},
            "total_duration_seconds": 0,
            "average_duration_seconds": 0,
            "most_contacted": [],
            "date_range": {}
        }
        
        if not call_logs:
            return stats
        
        # Count by type
        for log in call_logs:
            call_type = log.get("call_type", "Unknown")
            stats["by_type"][call_type] = stats["by_type"].get(call_type, 0) + 1
            
            # Count by contact
            contact = log.get("name") or log.get("number")
            stats["by_contact"][contact] = stats["by_contact"].get(contact, 0) + 1
            
            # Total duration
            stats["total_duration_seconds"] += log.get("duration_seconds", 0)
        
        # Average duration
        if stats["total_calls"] > 0:
            stats["average_duration_seconds"] = stats["total_duration_seconds"] // stats["total_calls"]
        
        # Most contacted (top 10)
        sorted_contacts = sorted(stats["by_contact"].items(), key=lambda x: x[1], reverse=True)
        stats["most_contacted"] = [
            {"contact": contact, "count": count} 
            for contact, count in sorted_contacts[:10]
        ]
        
        # Date range
        timestamps = [log["timestamp"] for log in call_logs if log["timestamp"] > 0]
        if timestamps:
            stats["date_range"] = {
                "earliest": self._format_timestamp(min(timestamps)),
                "latest": self._format_timestamp(max(timestamps))
            }
        
        return stats

    def _create_detailed_report(self, call_logs: List[Dict], statistics: Dict):
        """Create detailed text report"""
        report_file = self.output_dir / "call_logs_report.txt"
        
        with report_file.open("w", encoding="utf-8") as f:
            f.write("=" * 80 + "\n")
            f.write("CALL LOGS EXTRACTION REPORT\n")
            f.write("=" * 80 + "\n\n")
            
            # Statistics
            f.write("STATISTICS:\n")
            f.write("-" * 80 + "\n")
            f.write(f"Total Calls: {statistics['total_calls']}\n")
            f.write(f"Total Duration: {self._format_duration(statistics['total_duration_seconds'])}\n")
            f.write(f"Average Duration: {self._format_duration(statistics['average_duration_seconds'])}\n\n")
            
            # By type
            f.write("Calls by Type:\n")
            for call_type, count in statistics['by_type'].items():
                f.write(f"  {call_type}: {count}\n")
            f.write("\n")
            
            # Most contacted
            f.write("Most Contacted (Top 10):\n")
            for item in statistics['most_contacted']:
                f.write(f"  {item['contact']}: {item['count']} calls\n")
            f.write("\n")
            
            # Date range
            if statistics['date_range']:
                f.write(f"Date Range: {statistics['date_range']['earliest']} to {statistics['date_range']['latest']}\n\n")
            
            f.write("=" * 80 + "\n\n")
            
            # Detailed logs
            f.write("DETAILED CALL LOGS:\n")
            f.write("-" * 80 + "\n\n")
            
            for idx, log in enumerate(call_logs, 1):
                f.write(f"{idx}. {log['name']} ({log['number']})\n")
                f.write(f"   Type: {log['call_type']}\n")
                f.write(f"   Duration: {log['duration_formatted']}\n")
                f.write(f"   Date/Time: {log['datetime']}\n")
                f.write(f"   Call ID: {log['call_id']}\n")
                f.write("\n")

    def _create_timeline(self, call_logs: List[Dict]):
        """Create chronological timeline"""
        timeline_file = self.output_dir / "call_logs_timeline.txt"
        
        with timeline_file.open("w", encoding="utf-8") as f:
            f.write("=" * 80 + "\n")
            f.write("CALL LOGS TIMELINE (Chronological)\n")
            f.write("=" * 80 + "\n\n")
            
            for log in call_logs:
                f.write(f"{log['datetime']} | {log['call_type']:10} | "
                       f"{log['duration_formatted']:8} | {log['name']} ({log['number']})\n")