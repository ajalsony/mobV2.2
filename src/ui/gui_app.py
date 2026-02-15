import customtkinter as ctk
import sys
import threading
from pathlib import Path

# Add src to path if running directly (though gui_main.py handles this)
sys.path.append(str(Path(__file__).parent.parent))

from core.adb_handler import ADBHandler
from core.session_manager import SessionManager
from core.hash_manager import HashManager
from extraction.extraction_orchestrator import ExtractionOrchestrator

from ui.device_frame import DeviceFrame
from ui.extraction_frame import ExtractionFrame

class ForensicApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        
        self.title("Mobile Forensic Tool v2.0")
        self.geometry("1024x768")
        
        # Initialize Core Systems
        self.adb = ADBHandler()
        self.session_manager = SessionManager()
        self.hasher = HashManager()
        self.orchestrator = None # initialized after session creation
        
        # Grid Layout
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        
        # Sidebar
        self.sidebar = ctk.CTkFrame(self, width=200, corner_radius=0)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_rowconfigure(4, weight=1)
        
        self.logo_label = ctk.CTkLabel(self.sidebar, text="Forensic Tool", font=ctk.CTkFont(size=20, weight="bold"))
        self.logo_label.grid(row=0, column=0, padx=20, pady=(20, 10))
        
        # Main Content Area
        self.main_area = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        self.main_area.grid(row=0, column=1, sticky="nsew")
        self.main_area.grid_columnconfigure(0, weight=1)
        self.main_area.grid_rowconfigure(1, weight=1)
        
        # Device Frame (Top)
        self.device_frame = DeviceFrame(self.main_area, self.adb, self.on_device_selected)
        self.device_frame.grid(row=0, column=0, padx=20, pady=20, sticky="ew")
        
        # Extraction Frame (Bottom - functionality disabled until device connected)
        self.extraction_frame = ExtractionFrame(self.main_area, self.run_extraction)
        self.extraction_frame.grid(row=1, column=0, padx=20, pady=0, sticky="nsew")
        self.extraction_frame.btn_start.configure(state="disabled")

    def on_device_selected(self, device_id):
        print(f"Device selected: {device_id}")
        self.adb.select_device(device_id)
        
        # Create Session
        info = self.adb.get_device_info()
        session_id = self.session_manager.create_session(info)
        print(f"Session created: {session_id}")
        
        # Initialize Orchestrator
        self.orchestrator = ExtractionOrchestrator(self.adb, self.hasher, self.session_manager)
        
        # Enable Extraction Control
        self.extraction_frame.btn_start.configure(state="normal")
        self.extraction_frame.log(f"Connected to {info.get('model')} ({device_id})")
        self.extraction_frame.log(f"Session ID: {session_id}")

    def run_extraction(self, modules, extract_apks, progress_callback):
        if not self.orchestrator:
            progress_callback("Error: Orchestrator not initialized.")
            return

        # Run extraction in a separate thread to keep UI responsive
        # Note: Tkinter is not thread-safe for GUI updates, so we use after() or queue if strictly needed.
        # However, for simple logging, printing to stdout/callback might work if the callback handles it safely.
        # In this simple implementation, we'll run it directly in the thread spawned by ExtractionFrame.
        
        # Update orchestrator progress callback
        self.orchestrator.progress = progress_callback
        
        progress_callback("Starting orchestrator...")
        
        try:
            results = self.orchestrator.extract_specific(modules)
            progress_callback("Extraction finished.")
        except Exception as e:
            progress_callback(f"Orchestrator Error: {e}")

if __name__ == "__main__":
    app = ForensicApp()
    app.mainloop()
