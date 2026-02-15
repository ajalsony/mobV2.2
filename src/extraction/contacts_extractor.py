"""
Contacts Extractor for Android Forensics
Extracts contacts via ADB content provider queries
"""

from pathlib import Path
from typing import Dict, List
from datetime import datetime
import json
import re


class ContactsExtractor:
    """
    Extracts contact information from Android devices using ADB.
    Uses content provider URIs for non-root access.
    """

    def __init__(self, adb, session, hasher):
        self.adb = adb
        self.session = session
        self.hasher = hasher
        self.output_dir = self.session.get_session_path() / "contacts"

    def extract_all(self) -> Dict:
        """Extract all contact information"""
        results = {
            "success": False,
            "contacts": [],
            "total_contacts": 0,
            "errors": [],
            "extracted_at": datetime.utcnow().isoformat() + "Z"
        }

        try:
            # Get contact list
            contacts = self._extract_contacts()
            results["contacts"] = contacts
            results["total_contacts"] = len(contacts)
            
            # Create output directory
            self.output_dir.mkdir(parents=True, exist_ok=True)
            
            # Save to JSON
            output_file = self.output_dir / "contacts.json"
            with output_file.open("w", encoding="utf-8") as f:
                json.dump(contacts, f, indent=2, ensure_ascii=False)
            
            # Generate hash for evidence
            sha256 = self.hasher.hash_file(str(output_file), "sha256")
            
            self.session.register_evidence(
                source_path="content://com.android.contacts/contacts",
                local_path=str(output_file),
                sha256=sha256,
                size=output_file.stat().st_size
            )
            
            results["success"] = True
            
            # Also create human-readable report
            self._create_report(contacts)
            
        except Exception as e:
            results["errors"].append(f"Extraction failed: {str(e)}")
        
        return results

    def _extract_contacts(self) -> List[Dict]:
        """Query contacts using content provider"""
        contacts = []
        
        # Get basic contact info
        stdout, stderr, code = self.adb.run_command([
            'shell', 
            'content', 'query',
            '--uri', 'content://com.android.contacts/contacts',
            '--projection', 'display_name:_id'
        ])
        
        if code != 0 or not stdout.strip():
            return contacts
        
        # Parse contact IDs
        contact_ids = self._parse_content_query(stdout)
        
        # Get detailed info for each contact
        for contact_id in contact_ids:
            try:
                contact_data = self._get_contact_details(contact_id)
                if contact_data:
                    contacts.append(contact_data)
            except Exception as e:
                contacts.append({
                    "contact_id": contact_id.get("_id"),
                    "error": str(e)
                })
        
        return contacts

    def _get_contact_details(self, contact_id: Dict) -> Dict:
        """Get detailed information for a specific contact"""
        contact = {
            "contact_id": contact_id.get("_id"),
            "display_name": contact_id.get("display_name", "Unknown"),
            "phone_numbers": [],
            "emails": [],
            "addresses": [],
            "organizations": [],
            "notes": [],
            "extracted_at": datetime.utcnow().isoformat() + "Z"
        }
        
        # Query contact data
        stdout, _, code = self.adb.run_command([
            'shell',
            'content', 'query',
            '--uri', f'content://com.android.contacts/contacts/{contact["contact_id"]}/data'
        ])
        
        if code == 0 and stdout.strip():
            data_rows = self._parse_content_query(stdout)
            
            for row in data_rows:
                mimetype = row.get("mimetype", "")
                
                # Phone numbers
                if "vnd.android.cursor.item/phone" in mimetype:
                    contact["phone_numbers"].append({
                        "number": row.get("data1", ""),
                        "type": row.get("data2", ""),
                    })
                
                # Emails
                elif "vnd.android.cursor.item/email" in mimetype:
                    contact["emails"].append({
                        "email": row.get("data1", ""),
                        "type": row.get("data2", "")
                    })
                
                # Addresses
                elif "vnd.android.cursor.item/postal-address" in mimetype:
                    contact["addresses"].append({
                        "address": row.get("data1", ""),
                        "type": row.get("data2", "")
                    })
                
                # Organization
                elif "vnd.android.cursor.item/organization" in mimetype:
                    contact["organizations"].append({
                        "company": row.get("data1", ""),
                        "title": row.get("data4", "")
                    })
                
                # Notes
                elif "vnd.android.cursor.item/note" in mimetype:
                    if row.get("data1"):
                        contact["notes"].append(row.get("data1"))
        
        return contact

    def _parse_content_query(self, output: str) -> List[Dict]:
        """Parse ADB content query output"""
        results = []
        
        for line in output.strip().split('\n'):
            if not line.strip() or line.startswith('Row:'):
                continue
            
            row_data = {}
            # Parse key=value pairs
            parts = re.findall(r'(\w+)=([^,]*?)(?:,\s*\w+=|$)', line)
            
            for key, value in parts:
                row_data[key] = value.strip()
            
            if row_data:
                results.append(row_data)
        
        return results

    def _create_report(self, contacts: List[Dict]):
        """Create human-readable contact report"""
        report_file = self.output_dir / "contacts_report.txt"
        
        with report_file.open("w", encoding="utf-8") as f:
            f.write("=" * 80 + "\n")
            f.write("CONTACTS EXTRACTION REPORT\n")
            f.write("=" * 80 + "\n\n")
            f.write(f"Total Contacts: {len(contacts)}\n")
            f.write(f"Extracted: {datetime.utcnow().isoformat()}Z\n\n")
            f.write("-" * 80 + "\n\n")
            
            for idx, contact in enumerate(contacts, 1):
                if "error" in contact:
                    f.write(f"{idx}. ERROR: {contact.get('error')}\n\n")
                    continue
                
                f.write(f"{idx}. {contact['display_name']}\n")
                f.write(f"   ID: {contact['contact_id']}\n")
                
                if contact['phone_numbers']:
                    f.write("   Phone Numbers:\n")
                    for phone in contact['phone_numbers']:
                        f.write(f"     - {phone['number']} ({phone['type']})\n")
                
                if contact['emails']:
                    f.write("   Emails:\n")
                    for email in contact['emails']:
                        f.write(f"     - {email['email']} ({email['type']})\n")
                
                if contact['organizations']:
                    f.write("   Organizations:\n")
                    for org in contact['organizations']:
                        f.write(f"     - {org['company']} ({org['title']})\n")
                
                if contact['notes']:
                    f.write("   Notes:\n")
                    for note in contact['notes']:
                        f.write(f"     - {note}\n")
                
                f.write("\n" + "-" * 80 + "\n\n")