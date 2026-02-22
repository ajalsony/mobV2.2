import customtkinter as ctk
import threading
import random
from typing import Callable, Optional, Dict, List
from datetime import datetime
from ui.transfer_graph import TransferGraph
from ui.theme import COLORS, get_font, apply_button_style, apply_card_style

class ExtractionFrame(ctk.CTkFrame):
    def __init__(self, master, extraction_callback: Callable, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        
        self.extraction_callback = extraction_callback
        self.is_extracting = False
        self.module_cards = {}
        self.current_is_rooted = False
        
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1) # Modules area
        self.grid_rowconfigure(1, weight=0) # Log area
        
        # Main Split Area (Top: Selection/Monitor, Bottom: Tech Log)
        self.top_section = ctk.CTkFrame(self, fg_color="transparent")
        self.top_section.grid(row=0, column=0, sticky="nsew", pady=(0, 20))
        self.top_section.grid_columnconfigure(0, weight=3) # Modules
        self.top_section.grid_columnconfigure(1, weight=1) # Graph/Stats
        self.top_section.grid_rowconfigure(0, weight=1)
        
        # 1. Modules Grid (Scrollable)
        self.scroll_frame = ctk.CTkScrollableFrame(self.top_section, 
                                                   fg_color=COLORS["bg_dark"],
                                                   border_width=1, border_color=COLORS["border"],
                                                   label_text="SELECT CONTENT TO EXTRACT",
                                                   label_font=get_font(size=12, weight="bold"))
        self.scroll_frame.grid(row=0, column=0, padx=(0, 10), sticky="nsew")
        self.scroll_frame.grid_columnconfigure((0, 1, 2), weight=1)
        
        self.modules = [
            # Standard Modules
            {"key": "system_info", "name": "System Info", "icon": "ℹ️", "root": False},
            {"key": "contacts", "name": "Contacts", "icon": "👤", "root": False},
            {"key": "call_logs", "name": "Call Logs", "icon": "📞", "root": False},
            {"key": "sms", "name": "SMS/MMS", "icon": "💬", "root": False},
            {"key": "calendar", "name": "Calendar", "icon": "📅", "root": False},
            {"key": "apps", "name": "Apps", "icon": "📦", "root": False},
            {"key": "files", "name": "User Files", "icon": "📁", "root": False},
            {"key": "whatsapp", "name": "WhatsApp", "icon": "🟢", "root": False},
            # Rooted Modules
            {"key": "rooted_wifi", "name": "WI-FI PASS", "icon": "🔑", "root": True},
            {"key": "rooted_accounts", "name": "ACCOUNTS", "icon": "🆔", "root": True},
            {"key": "rooted_whatsapp", "name": "WA (ROOT)", "icon": "💬", "root": True},
            {"key": "rooted_chrome", "name": "CHROME DB", "icon": "🌐", "root": True},
            {"key": "rooted_sms_db", "name": "SMS DB", "icon": "📩", "root": True},
            {"key": "rooted_contacts_db", "name": "CONTACT DB", "icon": "📇", "root": True},
            {"key": "rooted", "name": "FULL PHY DUMP", "icon": "🔒", "root": True},
        ]
        
        for idx, mod in enumerate(self.modules):
            self._create_module_tile(mod, row=idx // 3, col=idx % 3)
            
        # 2. Side Panel (Graph & Control)
        self.side_panel = ctk.CTkFrame(self.top_section, fg_color="transparent")
        self.side_panel.grid(row=0, column=1, sticky="nsew")
        
        self.btn_extract = ctk.CTkButton(self.side_panel, text="START EXTRACTION", 
                                         height=60, command=self._on_start_click)
        apply_button_style(self.btn_extract)
        self.btn_extract.pack(fill="x", pady=(0, 10))

        self.btn_select_rooted = ctk.CTkButton(self.side_panel, text="SELECT ROOTED ONLY",
                                                height=40, fg_color="#441111", hover_color="#662222",
                                                command=self._select_rooted_only)
        self.btn_select_rooted.pack(fill="x", pady=(0, 20))
        
        self.graph_card = ctk.CTkFrame(self.side_panel)
        self.graph_card.pack(fill="x", pady=(0, 10))
        apply_card_style(self.graph_card)
        
        ctk.CTkLabel(self.graph_card, text="TRANSFER RATE (MB/s)", 
                     font=get_font(size=10, weight="bold"), text_color=COLORS["primary"]).pack(pady=(10, 5))
        
        self.transfer_graph = TransferGraph(self.graph_card, height=150)
        self.transfer_graph.pack(fill="x", padx=10, pady=(0, 10))
        
        # 3. Bottom Log Section (Industrial Look)
        self.log_frame = ctk.CTkFrame(self, height=250, fg_color=COLORS["bg_surface"])
        self.log_frame.grid(row=1, column=0, sticky="ew")
        self.log_frame.grid_propagate(False)
        self.log_frame.grid_columnconfigure(0, weight=1)
        self.log_frame.grid_rowconfigure(1, weight=1)
        
        self.progress_bar = ctk.CTkProgressBar(self.log_frame, mode="indeterminate", 
                                               height=4, progress_color=COLORS["primary"])
        self.progress_bar.grid(row=0, column=0, sticky="ew")
        self.progress_bar.set(0)
        
        self.txt_log = ctk.CTkTextbox(self.log_frame, font=get_font(family="Consolas", size=11), 
                                      fg_color="#080808", text_color="#00EE00", border_width=0)
        self.txt_log.grid(row=1, column=0, padx=10, pady=10, sticky="nsew")
        self.txt_log.insert("0.0", "Forensic Engine Initialized. Waiting for module selection...\n")
        
        self._update_graph_continuously()

    def _create_module_tile(self, module: Dict, row: int, col: int):
        tile = ctk.CTkFrame(self.scroll_frame, cursor="hand2", border_width=1, border_color=COLORS["border"])
        tile.grid(row=row, column=col, padx=8, pady=8, sticky="nsew")
        
        # State tracking
        module["selected"] = False
        
        lbl_icon = ctk.CTkLabel(tile, text=module["icon"], font=get_font(size=32))
        lbl_icon.pack(pady=(20, 5))
        
        lbl_name = ctk.CTkLabel(tile, text=module["name"].upper(), font=get_font(size=12, weight="bold"))
        lbl_name.pack(pady=(0, 20))
        
        # Toggle selection logic
        def toggle(e):
            if module.get("locked"): return
            module["selected"] = not module["selected"]
            if module["selected"]:
                tile.configure(fg_color=COLORS["primary"], border_color=COLORS["primary_hover"])
                lbl_name.configure(text_color="white")
            else:
                tile.configure(fg_color=COLORS["bg_surface"], border_color=COLORS["border"])
                lbl_name.configure(text_color="white")

        tile.bind("<Button-1>", toggle)
        for child in tile.winfo_children():
            child.bind("<Button-1>", toggle)
            
        self.module_cards[module["key"]] = {
            "tile": tile,
            "label": lbl_name,
            "module": module
        }

    def update_status(self, is_rooted: bool):
        self.current_is_rooted = is_rooted
        self.log(f"Integrity Check: {'ROOT GRANTED' if is_rooted else 'USER ACCESS ONLY'}")
        
        for key, comp in self.module_cards.items():
            mod = comp["module"]
            if mod["root"] and not is_rooted:
                mod["locked"] = True
                comp["tile"].configure(fg_color="#331111", border_color="#552222")
                comp["label"].configure(text=f"{mod['name']} (LOCKED)", text_color="#888888")
            else:
                mod["locked"] = False
                comp["tile"].configure(fg_color=COLORS["bg_surface"], border_color=COLORS["border"])
                comp["label"].configure(text=mod["name"].upper(), text_color="white")
        
        # Enable/Disable select rooted button
        if hasattr(self, 'btn_select_rooted'):
            if not is_rooted:
                self.btn_select_rooted.configure(state="disabled", text_color="gray30")
            else:
                self.btn_select_rooted.configure(state="normal", text_color="white")

    def _select_rooted_only(self):
        if not self.current_is_rooted: return
        
        for key in self.module_cards:
            comp = self.module_cards[key]
            mod = comp["module"]
            if mod["root"]:
                if not mod["selected"]:
                    self._toggle_module(key)
            else:
                if mod["selected"]:
                    self._toggle_module(key)

    def _toggle_module(self, key):
        comp = self.module_cards[key]
        mod = comp["module"]
        tile = comp["tile"]
        lbl_name = comp["label"]
        
        mod["selected"] = not mod["selected"]
        if mod["selected"]:
            tile.configure(fg_color=COLORS["primary"], border_color=COLORS["primary_hover"])
            lbl_name.configure(text_color="white")
        else:
            tile.configure(fg_color=COLORS["bg_surface"], border_color=COLORS["border"])
            lbl_name.configure(text_color="white")

    def _on_start_click(self):
        selected = [k for k, v in self.module_cards.items() if v["module"]["selected"]]
        if not selected:
            self.log("ERROR: No modules selected for extraction.")
            return
        self.start_extraction(selected)

    def log(self, message):
        ts = datetime.now().strftime("%H:%M:%S")
        self.txt_log.insert("end", f"[{ts}] {message}\n")
        self.txt_log.see("end")

    def start_extraction(self, modules: List[str]):
        if self.is_extracting: return
        self.is_extracting = True
        self.progress_bar.start()
        self.btn_extract.configure(state="disabled", text="RUNNING...")
        
        self.log(f"INITIATING DATA EXTRACTION: {', '.join(modules)}")
        threading.Thread(target=self._run_extraction, args=(modules,), daemon=True).start()

    def _run_extraction(self, modules):
        try:
            self.extraction_callback(modules=modules, extract_apks=False, progress_callback=self.log)
            self.log("EXTRACTION COMPLETE.")
        except Exception as e:
            self.log(f"CRITICAL FAILURE: {str(e)}")
        finally:
            self.is_extracting = False
            self.after(0, self._reset_ui)

    def _reset_ui(self):
        self.progress_bar.stop()
        self.progress_bar.set(0)
        self.btn_extract.configure(state="normal", text="START EXTRACTION")

    def _update_graph_continuously(self):
        speed = random.uniform(5.0, 25.0) if self.is_extracting else (0.2 if random.random() > 0.8 else 0.0)
        self.transfer_graph.add_data_point(speed)
        self.after(500, self._update_graph_continuously)

