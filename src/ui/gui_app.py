import customtkinter as ctk
import sys
import threading
from pathlib import Path
from datetime import datetime

# Add src to path if running directly
sys.path.append(str(Path(__file__).parent.parent))

from core.adb_handler import ADBHandler
from core.session_manager import SessionManager
from core.hash_manager import HashManager
from extraction.extraction_orchestrator import ExtractionOrchestrator

from ui.theme import COLORS, get_font
from ui.main_menu_frame import MainMenuFrame
from ui.device_frame import DeviceFrame
from ui.extraction_frame import ExtractionFrame

class ForensicApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        
        self.title("MOB-V2 | Digital Forensic Suite")
        self.geometry("1200x800")
        
        # Set appearance to match UFED (Dark mode, blue theme)
        ctk.set_appearance_mode("Dark")
        self.configure(fg_color=COLORS["bg_dark"])
        
        # Initialize Core Systems
        self.adb = ADBHandler()
        self.session_manager = SessionManager()
        self.hasher = HashManager()
        self.orchestrator = None
        
        # Navigation History
        self.view_stack = []
        
        # Main Layout (Header, Content, Footer)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1) # Content area expands
        
        self._setup_header()
        self._setup_content_area()
        self._setup_footer()
        
        # Show Home (Main Menu)
        self.show_view("main_menu")

    def _setup_header(self):
        self.header = ctk.CTkFrame(self, height=70, corner_radius=0, fg_color=COLORS["bg_surface"])
        self.header.grid(row=0, column=0, sticky="ew")
        self.header.grid_propagate(False)
        
        # Back Button
        self.btn_back = ctk.CTkButton(self.header, text="← BACK", width=80, height=40,
                                      fg_color="transparent", hover_color=COLORS["border"],
                                      font=get_font(size=14, weight="bold"),
                                      command=self.go_back)
        self.btn_back.pack(side="left", padx=20, pady=15)
        
        # App Title / Logo
        self.title_label = ctk.CTkLabel(self.header, text="MOB-V2 FORENSICS", 
                                        font=get_font(size=20, weight="bold"),
                                        text_color=COLORS["primary"])
        self.title_label.pack(side="left", padx=20)
        
        # Home Button
        self.btn_home = ctk.CTkButton(self.header, text="🏠 HOME", width=80, height=40,
                                      fg_color="transparent", hover_color=COLORS["border"],
                                      font=get_font(size=14, weight="bold"),
                                      command=lambda: self.show_view("main_menu", clear_history=True))
        self.btn_home.pack(side="right", padx=20, pady=15)
        
        # Status/User Info
        self.user_label = ctk.CTkLabel(self.header, text="ADMIN • SYSTEM READ-ONLY", 
                                       font=get_font(size=11), text_color=COLORS["text_dim"])
        self.user_label.pack(side="right", padx=20)

    def _setup_content_area(self):
        self.main_container = ctk.CTkFrame(self, fg_color="transparent", corner_radius=0)
        self.main_container.grid(row=1, column=0, sticky="nsew", padx=30, pady=30)
        self.main_container.grid_columnconfigure(0, weight=1)
        self.main_container.grid_rowconfigure(0, weight=1)
        
        self.views = {}
        # Views are initialized lazily or pre-initialized
        self.views["main_menu"] = MainMenuFrame(self.main_container, self.on_category_selected)
        self.views["device_selection"] = DeviceFrame(self.main_container, self.adb, self.on_device_selected)
        self.views["extraction"] = ExtractionFrame(self.main_container, self.run_extraction)
        
        for view in self.views.values():
            view.grid(row=0, column=0, sticky="nsew")

    def _setup_footer(self):
        self.footer = ctk.CTkFrame(self, height=40, corner_radius=0, fg_color=COLORS["bg_surface"])
        self.footer.grid(row=2, column=0, sticky="ew")
        self.footer.grid_propagate(False)
        
        self.status_label = ctk.CTkLabel(self.footer, text="● READY", 
                                         font=get_font(size=11, weight="bold"), text_color=COLORS["success"])
        self.status_label.pack(side="left", padx=20)
        
        self.time_label = ctk.CTkLabel(self.footer, text="", font=get_font(size=11))
        self.time_label.pack(side="right", padx=20)
        self._update_time()

    def _update_time(self):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.time_label.configure(text=now)
        self.after(1000, self._update_time)

    def show_view(self, name, clear_history=False):
        if clear_history:
            self.view_stack = []
        
        if self.view_stack and self.view_stack[-1] == name:
            return
            
        self.view_stack.append(name)
        
        if name in self.views:
            self.views[name].tkraise()
            
        # Update header title based on view
        titles = {
            "main_menu": "EXAMINATION METHOD",
            "device_selection": "DEVICE DISCOVERY",
            "extraction": "EXTRACTION MODULES"
        }
        self.title_label.configure(text=titles.get(name, "MOB-V2 FORENSICS"))
        
        # Hide back button on main menu
        if name == "main_menu":
            self.btn_back.configure(state="disabled", text_color="gray30")
        else:
            self.btn_back.configure(state="normal", text_color="white")

    def go_back(self):
        if len(self.view_stack) > 1:
            self.view_stack.pop() # Current view
            prev_view = self.view_stack.pop() # Previous view
            self.show_view(prev_view)

    def on_category_selected(self, category_id):
        print(f"Category selected: {category_id}")
        self.show_view("device_selection")

    def on_device_selected(self, device_id):
        print(f"Device selected: {device_id}")
        self.adb.select_device(device_id)
        
        info = self.adb.get_device_info()
        session_id = self.session_manager.create_session(info)
        
        self.orchestrator = ExtractionOrchestrator(self.adb, self.hasher, self.session_manager)
        
        is_rooted = self.adb.is_rooted()
        self.views["extraction"].update_status(is_rooted)
        self.views["extraction"].log(f"Connected to {info.get('model')} ({device_id})")
        
        self.status_label.configure(text=f"● CONNECTED: {info.get('model')}", text_color=COLORS["primary"])
        self.show_view("extraction")

    def run_extraction(self, modules, extract_apks, progress_callback):
        if not self.orchestrator:
            progress_callback("Error: Orchestrator not initialized.")
            return

        self.orchestrator.progress = progress_callback
        progress_callback("Starting extraction process...")
        
        try:
            results = self.orchestrator.extract_specific(modules)
            progress_callback("Extraction finished.")
            self.after(500, lambda: self.open_analysis_view(results))
        except Exception as e:
            progress_callback(f"Critical Error: {e}")

    def open_analysis_view(self, results):
        from ui.analysis_window import AnalysisWindow
        session_path = self.session_manager.get_session_path()
        analysis_win = AnalysisWindow(self, session_path, results)
        analysis_win.focus()

if __name__ == "__main__":
    app = ForensicApp()
    app.mainloop()

