"""
Calendar Events Extractor for Android Forensics
Extracts calendar events, reminders, and attendees
"""

from pathlib import Path
from typing import Dict, List
from datetime import datetime
import json
import re


class CalendarExtractor:
    """
    Extracts calendar events from Android devices.
    Includes event details, attendees, reminders, and recurrence.
    """

    def __init__(self, adb, session, hasher):
        self.adb = adb
        self.session = session
        self.hasher = hasher
        self.output_dir = self.session.get_session_path() / "calendar"

    def extract_all(self) -> Dict:
        """Extract all calendar events"""
        results = {
            "success": False,
            "events": [],
            "total_events": 0,
            "calendars": [],
            "statistics": {},
            "errors": [],
            "extracted_at": datetime.utcnow().isoformat() + "Z"
        }

        try:
            # Get calendar list
            calendars = self._extract_calendars()
            results["calendars"] = calendars
            
            # Get events
            events = self._extract_events()
            results["events"] = events
            results["total_events"] = len(events)
            
            # Generate statistics
            results["statistics"] = self._generate_statistics(events)
            
            # Create output directory
            self.output_dir.mkdir(parents=True, exist_ok=True)
            
            # Save to JSON
            output_file = self.output_dir / "calendar_events.json"
            with output_file.open("w", encoding="utf-8") as f:
                json.dump({
                    "calendars": calendars,
                    "events": events,
                    "statistics": results["statistics"]
                }, f, indent=2, ensure_ascii=False)
            
            # Hash for evidence
            sha256 = self.hasher.hash_file(str(output_file), "sha256")
            
            self.session.register_evidence(
                source_path="content://com.android.calendar/events",
                local_path=str(output_file),
                sha256=sha256,
                size=output_file.stat().st_size
            )
            
            # Create reports
            self._create_detailed_report(events, calendars, results["statistics"])
            self._create_timeline(events)
            
            results["success"] = True
            
        except Exception as e:
            results["errors"].append(f"Calendar extraction failed: {str(e)}")
        
        return results

    def _extract_calendars(self) -> List[Dict]:
        """Get list of calendars"""
        calendars = []
        
        stdout, _, code = self.adb.run_command([
            'shell',
            'content', 'query',
            '--uri', 'content://com.android.calendar/calendars',
            '--projection', '_id:calendar_displayName:account_name'
        ])
        
        if code != 0 or not stdout.strip():
            return calendars
        
        for line in stdout.strip().split('\n'):
            if not line.strip() or line.startswith('Row:'):
                continue
            
            cal_data = self._parse_content_line(line)
            if cal_data:
                calendars.append({
                    "calendar_id": cal_data.get("_id", ""),
                    "name": cal_data.get("calendar_displayName", "Unknown"),
                    "account": cal_data.get("account_name", "Unknown")
                })
        
        return calendars

    def _extract_events(self) -> List[Dict]:
        """Extract calendar events"""
        events = []
        
        stdout, _, code = self.adb.run_command([
            'shell',
            'content', 'query',
            '--uri', 'content://com.android.calendar/events',
            '--projection', '_id:title:description:eventLocation:dtstart:dtend:allDay:rrule:calendar_id'
        ])
        
        if code != 0 or not stdout.strip():
            return events
        
        for line in stdout.strip().split('\n'):
            if not line.strip() or line.startswith('Row:'):
                continue
            
            event_data = self._parse_event_line(line)
            if event_data:
                # Get attendees for this event
                event_data["attendees"] = self._get_event_attendees(event_data["event_id"])
                events.append(event_data)
        
        # Sort by start time
        events.sort(key=lambda x: x.get("start_timestamp", 0))
        
        return events

    def _parse_event_line(self, line: str) -> Dict:
        """Parse event data line"""
        data = self._parse_content_line(line)
        
        if not data:
            return None
        
        event = {
            "event_id": data.get("_id", ""),
            "title": data.get("title", "Untitled"),
            "description": data.get("description", ""),
            "location": data.get("eventLocation", ""),
            "calendar_id": data.get("calendar_id", ""),
            "all_day": data.get("allDay", "0") == "1",
            "recurrence_rule": data.get("rrule", ""),
            "start_timestamp": int(data.get("dtstart", 0)),
            "end_timestamp": int(data.get("dtend", 0)),
            "start_datetime": self._format_timestamp(int(data.get("dtstart", 0))),
            "end_datetime": self._format_timestamp(int(data.get("dtend", 0))),
            "extracted_at": datetime.utcnow().isoformat() + "Z"
        }
        
        return event

    def _get_event_attendees(self, event_id: str) -> List[Dict]:
        """Get attendees for a specific event"""
        attendees = []
        
        stdout, _, code = self.adb.run_command([
            'shell',
            'content', 'query',
            '--uri', 'content://com.android.calendar/attendees',
            '--where', f'"event_id={event_id}"'
        ])
        
        if code == 0 and stdout.strip():
            for line in stdout.strip().split('\n'):
                if not line.strip() or line.startswith('Row:'):
                    continue
                
                attendee_data = self._parse_content_line(line)
                if attendee_data:
                    attendees.append({
                        "name": attendee_data.get("attendeeName", ""),
                        "email": attendee_data.get("attendeeEmail", ""),
                        "status": attendee_data.get("attendeeStatus", ""),
                        "type": attendee_data.get("attendeeType", "")
                    })
        
        return attendees

    def _parse_content_line(self, line: str) -> Dict:
        """Parse content query output line"""
        data = {}
        matches = re.findall(r'(\w+)=([^,]*?)(?:,\s*\w+=|$)', line)
        
        for key, value in matches:
            data[key] = value.strip()
        
        return data if data else None

    def _format_timestamp(self, timestamp_ms: int) -> str:
        """Convert timestamp to ISO format"""
        if timestamp_ms == 0:
            return "Unknown"
        try:
            dt = datetime.fromtimestamp(timestamp_ms / 1000.0)
            return dt.isoformat()
        except:
            return "Invalid"

    def _generate_statistics(self, events: List[Dict]) -> Dict:
        """Generate statistics from calendar events"""
        stats = {
            "total_events": len(events),
            "by_calendar": {},
            "with_location": 0,
            "with_description": 0,
            "with_attendees": 0,
            "recurring_events": 0,
            "all_day_events": 0,
            "date_range": {}
        }
        
        for event in events:
            # Count by calendar
            cal_id = event.get("calendar_id", "Unknown")
            stats["by_calendar"][cal_id] = stats["by_calendar"].get(cal_id, 0) + 1
            
            # Count features
            if event.get("location"):
                stats["with_location"] += 1
            if event.get("description"):
                stats["with_description"] += 1
            if event.get("attendees"):
                stats["with_attendees"] += 1
            if event.get("recurrence_rule"):
                stats["recurring_events"] += 1
            if event.get("all_day"):
                stats["all_day_events"] += 1
        
        # Date range
        timestamps = [e["start_timestamp"] for e in events if e["start_timestamp"] > 0]
        if timestamps:
            stats["date_range"] = {
                "earliest": self._format_timestamp(min(timestamps)),
                "latest": self._format_timestamp(max(timestamps))
            }
        
        return stats

    def _create_detailed_report(self, events: List[Dict], calendars: List[Dict], stats: Dict):
        """Create detailed calendar report"""
        report_file = self.output_dir / "calendar_report.txt"
        
        with report_file.open("w", encoding="utf-8") as f:
            f.write("=" * 80 + "\n")
            f.write("CALENDAR EVENTS EXTRACTION REPORT\n")
            f.write("=" * 80 + "\n\n")
            
            # Calendars
            f.write("CALENDARS:\n")
            f.write("-" * 80 + "\n")
            for cal in calendars:
                f.write(f"ID: {cal['calendar_id']} - {cal['name']} ({cal['account']})\n")
            f.write("\n")
            
            # Statistics
            f.write("STATISTICS:\n")
            f.write("-" * 80 + "\n")
            f.write(f"Total Events: {stats['total_events']}\n")
            f.write(f"Events with Location: {stats['with_location']}\n")
            f.write(f"Events with Description: {stats['with_description']}\n")
            f.write(f"Events with Attendees: {stats['with_attendees']}\n")
            f.write(f"Recurring Events: {stats['recurring_events']}\n")
            f.write(f"All-Day Events: {stats['all_day_events']}\n\n")
            
            if stats['date_range']:
                f.write(f"Date Range: {stats['date_range']['earliest']} to "
                       f"{stats['date_range']['latest']}\n\n")
            
            # Detailed events
            f.write("=" * 80 + "\n")
            f.write("DETAILED EVENTS:\n")
            f.write("=" * 80 + "\n\n")
            
            for idx, event in enumerate(events, 1):
                f.write(f"{idx}. {event['title']}\n")
                f.write(f"   Start: {event['start_datetime']}\n")
                f.write(f"   End: {event['end_datetime']}\n")
                
                if event['location']:
                    f.write(f"   Location: {event['location']}\n")
                
                if event['description']:
                    f.write(f"   Description: {event['description'][:100]}...\n")
                
                if event['all_day']:
                    f.write(f"   All Day Event: Yes\n")
                
                if event['recurrence_rule']:
                    f.write(f"   Recurrence: {event['recurrence_rule']}\n")
                
                if event['attendees']:
                    f.write(f"   Attendees ({len(event['attendees'])}):\n")
                    for attendee in event['attendees']:
                        f.write(f"     - {attendee['name']} <{attendee['email']}>\n")
                
                f.write("\n")

    def _create_timeline(self, events: List[Dict]):
        """Create chronological timeline of events"""
        timeline_file = self.output_dir / "calendar_timeline.txt"
        
        with timeline_file.open("w", encoding="utf-8") as f:
            f.write("=" * 80 + "\n")
            f.write("CALENDAR EVENTS TIMELINE\n")
            f.write("=" * 80 + "\n\n")
            
            for event in events:
                location = f" @ {event['location']}" if event['location'] else ""
                attendees = f" [{len(event['attendees'])} attendees]" if event['attendees'] else ""
                
                f.write(f"{event['start_datetime']} - {event['title']}{location}{attendees}\n")