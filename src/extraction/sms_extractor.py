"""
SMS/MMS Extractor for Android Forensics
Extracts text messages via ADB (Android <= 7 or specific conditions)
"""

from pathlib import Path
from typing import Dict, List
from datetime import datetime
import json
import re


class SMSExtractor:
    """
    Extracts SMS/MMS messages from Android devices.
    Note: May be restricted on Android 8+ depending on device configuration.
    """

    MESSAGE_TYPES = {
        "1": "Inbox (Received)",
        "2": "Sent",
        "3": "Draft",
        "4": "Outbox",
        "5": "Failed",
        "6": "Queued"
    }

    def __init__(self, adb, session, hasher):
        self.adb = adb
        self.session = session
        self.hasher = hasher
        self.output_dir = self.session.get_session_path() / "sms"

    def extract_all(self) -> Dict:
        """Extract all SMS messages"""
        results = {
            "success": False,
            "messages": [],
            "total_messages": 0,
            "statistics": {},
            "warnings": [],
            "errors": [],
            "extracted_at": datetime.utcnow().isoformat() + "Z"
        }

        try:
            # Try to extract SMS
            messages = self._extract_sms()
            
            if not messages:
                results["warnings"].append(
                    "No SMS messages found. This may be due to:\n"
                    "  - Android 8+ privacy restrictions\n"
                    "  - App permissions\n"
                    "  - No messages present"
                )
            else:
                results["messages"] = messages
                results["total_messages"] = len(messages)
                results["statistics"] = self._generate_statistics(messages)
                
                # Create output directory
                self.output_dir.mkdir(parents=True, exist_ok=True)
                
                # Save to JSON
                output_file = self.output_dir / "sms_messages.json"
                with output_file.open("w", encoding="utf-8") as f:
                    json.dump({
                        "messages": messages,
                        "statistics": results["statistics"]
                    }, f, indent=2, ensure_ascii=False)
                
                # Hash for evidence
                sha256 = self.hasher.hash_file(str(output_file), "sha256")
                
                self.session.register_evidence(
                    source_path="content://sms",
                    local_path=str(output_file),
                    sha256=sha256,
                    size=output_file.stat().st_size
                )
                
                # Create reports
                self._create_detailed_report(messages, results["statistics"])
                self._create_conversation_view(messages)
                
                results["success"] = True
            
        except Exception as e:
            results["errors"].append(f"Extraction failed: {str(e)}")
        
        return results

    def _extract_sms(self) -> List[Dict]:
        """Query SMS messages using content provider"""
        messages = []
        
        # Try to query SMS content provider
        stdout, stderr, code = self.adb.run_command([
            'shell',
            'content', 'query',
            '--uri', 'content://sms',
            '--projection', '_id:address:date:body:type:read:thread_id'
        ])
        
        if code != 0:
            # Try alternative method
            stdout, stderr, code = self.adb.run_command([
                'shell',
                'content', 'query',
                '--uri', 'content://sms/inbox'
            ])
        
        if code != 0 or not stdout.strip():
            return messages
        
        # Parse output
        for line in stdout.strip().split('\n'):
            if not line.strip() or line.startswith('Row:'):
                continue
            
            msg_data = self._parse_sms_line(line)
            if msg_data:
                messages.append(msg_data)
        
        # Sort by date (newest first)
        messages.sort(key=lambda x: x.get("timestamp", 0), reverse=True)
        
        return messages

    def _parse_sms_line(self, line: str) -> Dict:
        """Parse a single SMS line"""
        data = {}
        
        # Extract key=value pairs
        matches = re.findall(r'(\w+)=([^,]*?)(?:,\s*\w+=|$)', line)
        
        for key, value in matches:
            data[key] = value.strip()
        
        if not data:
            return None
        
        # Process and format
        message = {
            "message_id": data.get("_id", ""),
            "address": data.get("address", "Unknown"),
            "body": data.get("body", ""),
            "message_type": self.MESSAGE_TYPES.get(data.get("type", ""), "Unknown"),
            "read": data.get("read", "0") == "1",
            "thread_id": data.get("thread_id", ""),
            "timestamp": int(data.get("date", 0)),
            "datetime": self._format_timestamp(int(data.get("date", 0))),
            "extracted_at": datetime.utcnow().isoformat() + "Z"
        }
        
        return message

    def _format_timestamp(self, timestamp_ms: int) -> str:
        """Convert timestamp to ISO format"""
        if timestamp_ms == 0:
            return "Unknown"
        try:
            dt = datetime.fromtimestamp(timestamp_ms / 1000.0)
            return dt.isoformat()
        except:
            return "Invalid"

    def _generate_statistics(self, messages: List[Dict]) -> Dict:
        """Generate statistical analysis"""
        stats = {
            "total_messages": len(messages),
            "by_type": {},
            "by_contact": {},
            "threads": {},
            "read_unread": {"read": 0, "unread": 0},
            "date_range": {}
        }
        
        if not messages:
            return stats
        
        for msg in messages:
            # By type
            msg_type = msg.get("message_type", "Unknown")
            stats["by_type"][msg_type] = stats["by_type"].get(msg_type, 0) + 1
            
            # By contact
            contact = msg.get("address", "Unknown")
            stats["by_contact"][contact] = stats["by_contact"].get(contact, 0) + 1
            
            # By thread
            thread_id = msg.get("thread_id", "Unknown")
            stats["threads"][thread_id] = stats["threads"].get(thread_id, 0) + 1
            
            # Read/Unread
            if msg.get("read"):
                stats["read_unread"]["read"] += 1
            else:
                stats["read_unread"]["unread"] += 1
        
        # Date range
        timestamps = [msg["timestamp"] for msg in messages if msg["timestamp"] > 0]
        if timestamps:
            stats["date_range"] = {
                "earliest": self._format_timestamp(min(timestamps)),
                "latest": self._format_timestamp(max(timestamps))
            }
        
        return stats

    def _create_detailed_report(self, messages: List[Dict], statistics: Dict):
        """Create detailed text report"""
        report_file = self.output_dir / "sms_report.txt"
        
        with report_file.open("w", encoding="utf-8") as f:
            f.write("=" * 80 + "\n")
            f.write("SMS MESSAGES EXTRACTION REPORT\n")
            f.write("=" * 80 + "\n\n")
            
            # Statistics
            f.write("STATISTICS:\n")
            f.write("-" * 80 + "\n")
            f.write(f"Total Messages: {statistics['total_messages']}\n")
            f.write(f"Read: {statistics['read_unread']['read']}\n")
            f.write(f"Unread: {statistics['read_unread']['unread']}\n\n")
            
            # By type
            f.write("Messages by Type:\n")
            for msg_type, count in statistics['by_type'].items():
                f.write(f"  {msg_type}: {count}\n")
            f.write("\n")
            
            # By contact (top 10)
            sorted_contacts = sorted(statistics['by_contact'].items(), 
                                    key=lambda x: x[1], reverse=True)[:10]
            f.write("Most Active Contacts (Top 10):\n")
            for contact, count in sorted_contacts:
                f.write(f"  {contact}: {count} messages\n")
            f.write("\n")
            
            # Date range
            if statistics['date_range']:
                f.write(f"Date Range: {statistics['date_range']['earliest']} to "
                       f"{statistics['date_range']['latest']}\n\n")
            
            f.write("=" * 80 + "\n\n")
            
            # Detailed messages
            f.write("DETAILED MESSAGES:\n")
            f.write("-" * 80 + "\n\n")
            
            for idx, msg in enumerate(messages, 1):
                f.write(f"{idx}. {msg['message_type']} - {msg['address']}\n")
                f.write(f"   Date/Time: {msg['datetime']}\n")
                f.write(f"   Read: {'Yes' if msg['read'] else 'No'}\n")
                f.write(f"   Message: {msg['body'][:100]}{'...' if len(msg['body']) > 100 else ''}\n")
                f.write(f"   Thread ID: {msg['thread_id']}\n")
                f.write("\n")

    def _create_conversation_view(self, messages: List[Dict]):
        """Create conversation-style view grouped by thread"""
        conv_file = self.output_dir / "sms_conversations.txt"
        
        # Group by thread
        threads = {}
        for msg in messages:
            thread_id = msg.get("thread_id", "Unknown")
            if thread_id not in threads:
                threads[thread_id] = []
            threads[thread_id].append(msg)
        
        with conv_file.open("w", encoding="utf-8") as f:
            f.write("=" * 80 + "\n")
            f.write("SMS CONVERSATIONS (Grouped by Thread)\n")
            f.write("=" * 80 + "\n\n")
            
            for thread_id, thread_msgs in threads.items():
                # Sort messages in thread by date
                thread_msgs.sort(key=lambda x: x.get("timestamp", 0))
                
                # Get participants
                participants = set(msg["address"] for msg in thread_msgs)
                
                f.write(f"Thread ID: {thread_id}\n")
                f.write(f"Participants: {', '.join(participants)}\n")
                f.write(f"Messages: {len(thread_msgs)}\n")
                f.write("-" * 80 + "\n\n")
                
                for msg in thread_msgs:
                    direction = "→" if "Sent" in msg["message_type"] else "←"
                    f.write(f"{msg['datetime']} {direction} {msg['address']}\n")
                    f.write(f"{msg['body']}\n\n")
                
                f.write("=" * 80 + "\n\n")