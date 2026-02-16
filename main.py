"""
Mobile Data Extraction and Analysis Forensic Tool
Main entry point for comprehensive forensic extraction
"""

import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent / "src"))

from core.adb_handler import ADBHandler
from core.hash_manager import HashManager
from core.session_manager import SessionManager

# Import all extractors
from extraction.contacts_extractor import ContactsExtractor
from extraction.call_logs_extractor import CallLogsExtractor
from extraction.sms_extractor import SMSExtractor
from extraction.calendar_extractor import CalendarExtractor
from extraction.system_info_extractor import SystemInfoExtractor
from extraction.apps_extractor import AppsExtractor
from extraction.whatsapp_extractor import WhatsAppExtractor
from extraction.file_extractor import FileExtractor
from extraction.hidden_artifacts_extractor import HiddenArtifactsExtractor
from extraction.logs_extractor import LogsExtractor


def print_banner():
    """Print application banner"""
    print("\n" + "=" * 80)
    print(" " * 20 + "MOBILE FORENSIC EXTRACTION TOOL")
    print(" " * 25 + "Non-Rooted Android Devices")
    print(" " * 30 + "v2.0 - Complete")
    print("=" * 80 + "\n")


def print_menu():
    """Print main menu"""
    print("\n" + "-" * 80)
    print("EXTRACTION OPTIONS:")
    print("-" * 80)
    print("1. Full Extraction (ALL Available Data + Logs)")
    print("2. Communication Data (Contacts, Calls, SMS, Calendar)")
    print("3. System Information & Applications")
    print("4. Logs Only (System + App Logs)")
    print("5. WhatsApp & Media Files")
    print("6. Hidden Artifacts")
    print("7. Quick Device Info")
    print("8. Custom Selection")
    print("0. Exit")
    print("-" * 80)


def select_device(adb: ADBHandler) -> bool:
    """Select and connect to a device"""
    print("\n[*] Scanning for connected devices...")
    
    try:
        devices = adb.get_devices()
        
        if not devices:
            print("\n[!] No devices found!")
            print("\nPlease ensure:")
            print("  1. Device is connected via USB")
            print("  2. USB debugging is enabled")
            print("  3. Device is authorized (check device screen)")
            return False
        
        print(f"\n[✓] Found {len(devices)} device(s):\n")
        
        for idx, device in enumerate(devices, 1):
            print(f"{idx}. {device['model']}")
            print(f"   ID: {device['id']}")
            print(f"   Status: {device['status']}\n")
        
        # Select device
        if len(devices) == 1:
            choice = 1
            print(f"[*] Auto-selecting only device: {devices[0]['model']}")
        else:
            try:
                choice = int(input("Select device number: "))
                if choice < 1 or choice > len(devices):
                    print("[!] Invalid selection")
                    return False
            except ValueError:
                print("[!] Invalid input")
                return False
        
        selected_device = devices[choice - 1]
        adb.select_device(selected_device['id'])
        
        print(f"\n[✓] Connected to: {selected_device['model']}")
        
        # Get and display device info
        info = adb.get_device_info()
        print("\nDevice Details:")
        print("-" * 40)
        print(f"Manufacturer: {info['manufacturer']}")
        print(f"Model: {info['model']}")
        print(f"Android: {info['android_version']} (SDK {info['sdk_version']})")
        print(f"Build: {info['build_id']}")
        print(f"Rooted: {'Yes ⚠️' if adb.is_rooted() else 'No'}")
        
        return True
        
    except Exception as e:
        print(f"\n[✗] Error: {str(e)}")
        return False


def full_extraction(adb, session, hasher):
    """Perform comprehensive full extraction"""
    print("\n" + "=" * 80)
    print("FULL FORENSIC EXTRACTION - ALL DATA")
    print("=" * 80)
    
    # Confirm
    print("\nThis will extract:")
    print("  • System Information")
    print("  • Contacts, Calls, SMS, Calendar")
    print("  • Installed Applications")
    print("  • WhatsApp Media")
    print("  • Photos, Videos, Documents")
    print("  • Hidden Artifacts")
    print("  • System & Application Logs")
    
    confirm = input("\nProceed? (y/n): ").lower()
    if confirm != 'y':
        print("[!] Cancelled")
        return
    
    extract_apks = input("Extract APK files? (Large, y/n): ").lower() == 'y'
    
    print("\n" + "=" * 80)
    print("[*] Starting comprehensive extraction...")
    print("[*] This may take 10-30 minutes depending on device data...")
    print("=" * 80 + "\n")
    
    results = {}
    
    # 1. System Information
    print("[1/10] Extracting System Information...")
    try:
        system_ext = SystemInfoExtractor(adb, session, hasher)
        results['system_info'] = system_ext.extract_all()
        print("      ✓ System information extracted")
    except Exception as e:
        print(f"      ✗ Error: {e}")
    
    # 2. Contacts
    print("\n[2/10] Extracting Contacts...")
    try:
        contacts_ext = ContactsExtractor(adb, session, hasher)
        results['contacts'] = contacts_ext.extract_all()
        print(f"      ✓ {results['contacts'].get('total_contacts', 0)} contacts extracted")
    except Exception as e:
        print(f"      ✗ Error: {e}")
    
    # 3. Call Logs
    print("\n[3/10] Extracting Call Logs...")
    try:
        calls_ext = CallLogsExtractor(adb, session, hasher)
        results['call_logs'] = calls_ext.extract_all()
        print(f"      ✓ {results['call_logs'].get('total_calls', 0)} calls extracted")
    except Exception as e:
        print(f"      ✗ Error: {e}")
    
    # 4. SMS
    print("\n[4/10] Extracting SMS Messages...")
    try:
        sms_ext = SMSExtractor(adb, session, hasher)
        results['sms'] = sms_ext.extract_all()
        print(f"      ✓ {results['sms'].get('total_messages', 0)} messages extracted")
    except Exception as e:
        print(f"      ✗ Error: {e}")
    
    # 5. Calendar
    print("\n[5/10] Extracting Calendar Events...")
    try:
        calendar_ext = CalendarExtractor(adb, session, hasher)
        results['calendar'] = calendar_ext.extract_all()
        print(f"      ✓ {results['calendar'].get('total_events', 0)} events extracted")
    except Exception as e:
        print(f"      ✗ Error: {e}")
    
    # 6. Applications
    print("\n[6/10] Extracting Application Information...")
    try:
        apps_ext = AppsExtractor(adb, session, hasher)
        results['apps'] = apps_ext.extract_all(extract_apks=extract_apks)
        print(f"      ✓ {results['apps'].get('total_apps', 0)} apps analyzed")
    except Exception as e:
        print(f"      ✗ Error: {e}")
    
    # 7. Logs (NEW)
    print("\n[7/10] Extracting System & Application Logs...")
    try:
        logs_ext = LogsExtractor(adb, session, hasher)
        results['logs'] = logs_ext.extract_all()
        print(f"      ✓ Logs extracted (logcat + dumpsys + app logs)")
    except Exception as e:
        print(f"      ✗ Error: {e}")
    
    # 8. WhatsApp
    print("\n[8/10] Extracting WhatsApp Media...")
    try:
        whatsapp_ext = WhatsAppExtractor(adb, session, hasher)
        results['whatsapp'] = whatsapp_ext.extract_all()
        print(f"      ✓ {len(results['whatsapp'].get('extracted', []))} WhatsApp files")
    except Exception as e:
        print(f"      ✗ Error: {e}")
    
    # 9. Hidden Artifacts
    print("\n[9/10] Extracting Hidden Artifacts...")
    try:
        hidden_ext = HiddenArtifactsExtractor(adb, session, hasher)
        results['hidden'] = hidden_ext.extract_all()
        print(f"      ✓ Hidden artifacts extracted")
    except Exception as e:
        print(f"      ✗ Error: {e}")
    
    # 10. Media Files
    print("\n[10/10] Extracting Media Files...")
    try:
        file_ext = FileExtractor(adb, hasher, session, lambda x: print(f"      {x}"))
        
        # Extract images
        img_result = file_ext.extract_images()
        # Extract videos
        vid_result = file_ext.extract_videos()
        # Extract audio
        aud_result = file_ext.extract_audio()
        # Extract documents
        doc_result = file_ext.extract_documents()
        
        total_files = (img_result.get('files_extracted', 0) +
                      vid_result.get('files_extracted', 0) +
                      aud_result.get('files_extracted', 0) +
                      doc_result.get('files_extracted', 0))
        
        print(f"      ✓ {total_files} media files extracted")
        results['files'] = {
            'images': img_result,
            'videos': vid_result,
            'audio': aud_result,
            'documents': doc_result,
            'total_files': total_files
        }
    except Exception as e:
        print(f"      ✗ Error: {e}")
    
    # Generate summary
    print_extraction_summary(results, session)


def communication_extraction(adb, session, hasher):
    """Extract communication data only"""
    print("\n" + "=" * 80)
    print("COMMUNICATION DATA EXTRACTION")
    print("=" * 80 + "\n")
    
    results = {}
    
    # Contacts
    print("[1/4] Extracting Contacts...")
    try:
        contacts_ext = ContactsExtractor(adb, session, hasher)
        results['contacts'] = contacts_ext.extract_all()
        print(f"      ✓ {results['contacts'].get('total_contacts', 0)} contacts")
    except Exception as e:
        print(f"      ✗ Error: {e}")
    
    # Call Logs
    print("\n[2/4] Extracting Call Logs...")
    try:
        calls_ext = CallLogsExtractor(adb, session, hasher)
        results['call_logs'] = calls_ext.extract_all()
        print(f"      ✓ {results['call_logs'].get('total_calls', 0)} calls")
    except Exception as e:
        print(f"      ✗ Error: {e}")
    
    # SMS
    print("\n[3/4] Extracting SMS Messages...")
    try:
        sms_ext = SMSExtractor(adb, session, hasher)
        results['sms'] = sms_ext.extract_all()
        print(f"      ✓ {results['sms'].get('total_messages', 0)} messages")
    except Exception as e:
        print(f"      ✗ Error: {e}")
    
    # Calendar
    print("\n[4/4] Extracting Calendar Events...")
    try:
        calendar_ext = CalendarExtractor(adb, session, hasher)
        results['calendar'] = calendar_ext.extract_all()
        print(f"      ✓ {results['calendar'].get('total_events', 0)} events")
    except Exception as e:
        print(f"      ✗ Error: {e}")
    
    print_extraction_summary(results, session)


def system_extraction(adb, session, hasher):
    """Extract system information and apps"""
    print("\n" + "=" * 80)
    print("SYSTEM INFORMATION & APPLICATIONS")
    print("=" * 80 + "\n")
    
    extract_apks = input("Extract APK files? (Large, y/n): ").lower() == 'y'
    
    results = {}
    
    # System Info
    print("\n[1/2] Extracting System Information...")
    try:
        system_ext = SystemInfoExtractor(adb, session, hasher)
        results['system_info'] = system_ext.extract_all()
        print("      ✓ System information extracted")
    except Exception as e:
        print(f"      ✗ Error: {e}")
    
    # Applications
    print("\n[2/2] Extracting Application Information...")
    try:
        apps_ext = AppsExtractor(adb, session, hasher)
        results['apps'] = apps_ext.extract_all(extract_apks=extract_apks)
        print(f"      ✓ {results['apps'].get('total_apps', 0)} apps analyzed")
    except Exception as e:
        print(f"      ✗ Error: {e}")
    
    print_extraction_summary(results, session)


def logs_extraction(adb, session, hasher):
    """Extract logs only"""
    print("\n" + "=" * 80)
    print("SYSTEM & APPLICATION LOGS EXTRACTION")
    print("=" * 80 + "\n")
    
    print("[*] This will extract:")
    print("  • System logcat (main, system, events, radio, crash)")
    print("  • All dumpsys service information")
    print("  • Per-app detailed information")
    print("\n[!] This may produce large output files (100MB+)")
    
    confirm = input("\nProceed? (y/n): ").lower()
    if confirm != 'y':
        print("[!] Cancelled")
        return
    
    print()
    results = {}
    
    try:
        logs_ext = LogsExtractor(adb, session, hasher)
        results['logs'] = logs_ext.extract_all()
        
        stats = results['logs'].get('statistics', {})
        print("\n✓ Extraction Complete:")
        print(f"  • Logcat: {stats.get('logcat', {}).get('total_lines', 0):,} lines")
        print(f"  • Dumpsys: {stats.get('dumpsys', {}).get('services_extracted', 0)} services")
        print(f"  • Apps: {stats.get('app_logs', {}).get('apps_extracted', 0)} apps")
        
    except Exception as e:
        print(f"✗ Error: {e}")
    
    print_extraction_summary(results, session)


def media_extraction(adb, session, hasher):
    """Extract WhatsApp and media files"""
    print("\n" + "=" * 80)
    print("WHATSAPP & MEDIA FILES EXTRACTION")
    print("=" * 80 + "\n")
    
    results = {}
    
    # WhatsApp
    print("[1/3] Extracting WhatsApp Media...")
    try:
        whatsapp_ext = WhatsAppExtractor(adb, session, hasher)
        results['whatsapp'] = whatsapp_ext.extract_all()
        print(f"      ✓ {len(results['whatsapp'].get('extracted', []))} files")
    except Exception as e:
        print(f"      ✗ Error: {e}")
    
    # Hidden Artifacts
    print("\n[2/3] Extracting Hidden Artifacts...")
    try:
        hidden_ext = HiddenArtifactsExtractor(adb, session, hasher)
        results['hidden'] = hidden_ext.extract_all()
        print("      ✓ Hidden artifacts extracted")
    except Exception as e:
        print(f"      ✗ Error: {e}")
    
    # Media Files
    print("\n[3/3] Extracting Media Files...")
    try:
        file_ext = FileExtractor(adb, hasher, session, lambda x: print(f"      {x}"))
        
        img_result = file_ext.extract_images()
        vid_result = file_ext.extract_videos()
        aud_result = file_ext.extract_audio()
        doc_result = file_ext.extract_documents()
        
        total = (img_result.get('files_extracted', 0) +
                vid_result.get('files_extracted', 0) +
                aud_result.get('files_extracted', 0) +
                doc_result.get('files_extracted', 0))
        
        print(f"      ✓ {total} files extracted")
        
    except Exception as e:
        print(f"      ✗ Error: {e}")
    
    print_extraction_summary(results, session)


def hidden_extraction(adb, session, hasher):
    """Extract hidden artifacts only"""
    print("\n" + "=" * 80)
    print("HIDDEN ARTIFACTS EXTRACTION")
    print("=" * 80 + "\n")
    
    results = {}
    
    try:
        hidden_ext = HiddenArtifactsExtractor(adb, session, hasher)
        results['hidden'] = hidden_ext.extract_all()
        
        print("✓ Hidden artifacts extracted:")
        print(f"  • Non-root items: {len(results['hidden'].get('non_root', []))}")
        if results['hidden'].get('root'):
            print(f"  • Root items: {len(results['hidden'].get('root', []))}")
            
    except Exception as e:
        print(f"✗ Error: {e}")
    
    print_extraction_summary(results, session)


def quick_device_info(adb):
    """Display quick device information"""
    try:
        info = adb.get_device_info()
        
        print("\n" + "=" * 80)
        print("DEVICE INFORMATION")
        print("=" * 80 + "\n")
        
        print(f"Device ID:       {adb.current_device}")
        print(f"Manufacturer:    {info['manufacturer']}")
        print(f"Model:           {info['model']}")
        print(f"Android:         {info['android_version']} (SDK {info['sdk_version']})")
        print(f"Build ID:        {info['build_id']}")
        print(f"Rooted:          {'Yes ⚠️' if adb.is_rooted() else 'No'}")
        print("\n" + "=" * 80)
        
    except Exception as e:
        print(f"\n[✗] Error: {e}")


def print_extraction_summary(results: dict, session):
    """Print extraction results summary"""
    print("\n" + "=" * 80)
    print("EXTRACTION SUMMARY")
    print("=" * 80 + "\n")
    
    if 'system_info' in results:
        print("✓ System Information extracted")
    
    if 'contacts' in results:
        print(f"✓ Contacts: {results['contacts'].get('total_contacts', 0)}")
    
    if 'call_logs' in results:
        print(f"✓ Call Logs: {results['call_logs'].get('total_calls', 0)}")
    
    if 'sms' in results:
        print(f"✓ SMS: {results['sms'].get('total_messages', 0)}")
    
    if 'calendar' in results:
        print(f"✓ Calendar: {results['calendar'].get('total_events', 0)}")
    
    if 'apps' in results:
        print(f"✓ Applications: {results['apps'].get('total_apps', 0)}")
    
    if 'logs' in results:
        stats = results['logs'].get('statistics', {})
        print(f"✓ Logs: {stats.get('logcat', {}).get('buffers_extracted', 0)} buffers, "
              f"{stats.get('dumpsys', {}).get('services_extracted', 0)} services")
    
    if 'whatsapp' in results:
        print(f"✓ WhatsApp: {len(results['whatsapp'].get('extracted', []))} files")
    
    if 'files' in results:
        print(f"✓ Media Files: {results['files'].get('total_files', 0)}")
    
    print(f"\n✓ Session ID: {session.session_id}")
    print(f"✓ Evidence Path: {session.get_session_path()}")
    print("\n" + "=" * 80)


def main():
    """Main application entry point"""
    print_banner()
    
    try:
        # Initialize
        print("[*] Initializing ADB...")
        adb = ADBHandler()
        hasher = HashManager()
        
        # Select device
        if not select_device(adb):
            return 1
        
        # Create session
        device_info = adb.get_device_info()
        session = SessionManager()
        session_id = session.create_session(device_info)
        
        print(f"\n[✓] Forensic session created: {session_id}")
        
        # Main loop
        while True:
            print_menu()
            
            try:
                choice = input("\nSelect option: ").strip()
                
                if choice == "0":
                    print("\n[*] Closing session...")
                    session.close_session()
                    print("[✓] Session closed. Exiting...")
                    break
                
                elif choice == "1":
                    full_extraction(adb, session, hasher)
                
                elif choice == "2":
                    communication_extraction(adb, session, hasher)
                
                elif choice == "3":
                    system_extraction(adb, session, hasher)
                
                elif choice == "4":
                    logs_extraction(adb, session, hasher)
                
                elif choice == "5":
                    media_extraction(adb, session, hasher)
                
                elif choice == "6":
                    hidden_extraction(adb, session, hasher)
                
                elif choice == "7":
                    quick_device_info(adb)
                
                elif choice == "8":
                    print("\n[!] Custom selection not yet implemented")
                    print("    Use options 2-6 for specific extractions")
                
                else:
                    print("\n[!] Invalid option")
                    
            except KeyboardInterrupt:
                print("\n\n[!] Interrupted by user")
                break
            except Exception as e:
                print(f"\n[✗] Error: {str(e)}")
        
        session.close_session()
        
    except Exception as e:
        print(f"\n[✗] Fatal error: {str(e)}")
        return 1
    
    return 0


if __name__ == "__main__":
    sys.exit(main())    