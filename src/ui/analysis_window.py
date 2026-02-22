import customtkinter as ctk
import os
import json
from pathlib import Path
from datetime import datetime
from ui.theme import COLORS, get_font, apply_button_style, apply_card_style

class AnalysisWindow(ctk.CTkToplevel):
    def __init__(self, master, session_path, results=None, **kwargs):
        super().__init__(master, **kwargs)
        
        self.session_path = Path(session_path)
        self.results = results
        
        self.title(f"Forensic Analysis | Session: {self.session_path.name}")
        self.geometry("1100x750")
        self.configure(fg_color=COLORS["bg_dark"])
        self.after(200, self.lift)
        
        # Grid layout
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        
        # Header Section
        self.header = ctk.CTkFrame(self, fg_color=COLORS["bg_surface"], height=80, corner_radius=0)
        self.header.grid(row=0, column=0, sticky="ew")
        self.header.grid_columnconfigure(0, weight=1)
        
        self.title_label = ctk.CTkLabel(self.header, text="CASE DATA ANALYSIS", 
                                        font=get_font(size=22, weight="bold"),
                                        text_color=COLORS["primary"])
        self.title_label.grid(row=0, column=0, padx=20, pady=(15, 0), sticky="w")
        
        self.path_label = ctk.CTkLabel(self.header, text=f"SOURCE: {self.session_path}", 
                                       font=get_font(size=11), text_color=COLORS["text_dim"])
        self.path_label.grid(row=1, column=0, padx=20, pady=(0, 10), sticky="w")
        
        # Main Content
        self.tabview = ctk.CTkTabview(self, corner_radius=8, 
                                      segmented_button_selected_color=COLORS["primary"],
                                      segmented_button_selected_hover_color=COLORS["primary_hover"])
        self.tabview.grid(row=1, column=0, padx=20, pady=20, sticky="nsew")
        
        self.tab_evidence = self.tabview.add("EVIDENCE ITEMS")
        self.tab_report = self.tabview.add("CASE REPORT")
        
        # Setup Tabs
        self._setup_evidence_tab()
        self._setup_report_tab()

    def _setup_evidence_tab(self):
        self.tab_evidence.grid_columnconfigure(0, weight=1)
        self.tab_evidence.grid_rowconfigure(1, weight=1)
        
        # Search/Filter Bar
        filter_frame = ctk.CTkFrame(self.tab_evidence, fg_color="transparent")
        filter_frame.grid(row=0, column=0, padx=10, pady=10, sticky="ew")
        
        self.search_entry = ctk.CTkEntry(filter_frame, placeholder_text="Filter evidence...", height=35,
                                         fg_color=COLORS["bg_dark"], border_color=COLORS["border"])
        self.search_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))
        
        btn_refresh = ctk.CTkButton(filter_frame, text="RE-SCAN", width=100, command=self._load_evidence,
                                    fg_color=COLORS["border"], hover_color=COLORS["bg_dark"])
        btn_refresh.pack(side="right")
        
        # Scrollable area for evidence cards
        self.scroll_frame = ctk.CTkScrollableFrame(self.tab_evidence, fg_color=COLORS["bg_dark"],
                                                   border_width=1, border_color=COLORS["border"])
        self.scroll_frame.grid(row=1, column=0, padx=5, pady=5, sticky="nsew")
        self.scroll_frame.grid_columnconfigure(0, weight=1)
        
        self._load_evidence()

    def _load_evidence(self):
        # Clear existing
        for widget in self.scroll_frame.winfo_children():
            widget.destroy()
            
        evidence_log_path = self.session_path / "evidence_log.json"
        if not evidence_log_path.exists():
            ctk.CTkLabel(self.scroll_frame, text="No evidence registry found.", font=get_font(size=14)).pack(pady=40)
            return
            
        try:
            with open(evidence_log_path, "r") as f:
                log_data = json.load(f)
                
            if not log_data:
                ctk.CTkLabel(self.scroll_frame, text="Evidence registry is empty.").pack(pady=40)
                return
                
            for record in reversed(log_data):
                self._create_evidence_card(record)
        except Exception as e:
            ctk.CTkLabel(self.scroll_frame, text=f"Error loading evidence: {e}", text_color=COLORS["error"]).pack(pady=40)

    def _create_evidence_card(self, record):
        card = ctk.CTkFrame(self.scroll_frame)
        card.pack(fill="x", padx=10, pady=5)
        apply_card_style(card)
        
        local_path = record.get('local_path', '')
        file_name = os.path.basename(local_path)
        
        info_frame = ctk.CTkFrame(card, fg_color="transparent")
        info_frame.pack(side="left", fill="both", expand=True, padx=20, pady=15)
        
        lbl_name = ctk.CTkLabel(info_frame, text=file_name.upper(), font=get_font(size=14, weight="bold"))
        lbl_name.pack(anchor="w")
        
        lbl_meta = ctk.CTkLabel(info_frame, 
                                text=f"Source: {record.get('source_path')} | Size: {record.get('size', 0)/1024:.1f} KB",
                                font=get_font(size=11), text_color=COLORS["text_dim"])
        lbl_meta.pack(anchor="w")
        
        lbl_hash = ctk.CTkLabel(info_frame, text=f"SHA256: {record.get('sha256')[:32]}...", 
                                font=get_font(family="Consolas", size=10), text_color=COLORS["primary"])
        lbl_hash.pack(anchor="w")
        
        # Action Buttons
        btn_frame = ctk.CTkFrame(card, fg_color="transparent")
        btn_frame.pack(side="right", padx=20)
        
        btn_open = ctk.CTkButton(btn_frame, text="VIEW DATA", width=120, height=35, 
                                 command=lambda p=local_path: self._open_file(p))
        apply_button_style(btn_open)
        btn_open.pack(side="top", pady=5)
        
        btn_folder = ctk.CTkButton(btn_frame, text="LOCATE", width=120, height=35, 
                                   fg_color=COLORS["border"], hover_color=COLORS["bg_dark"],
                                   command=lambda p=local_path: self._open_folder(p))
        btn_folder.pack(side="top", pady=5)

    def _open_file(self, path):
        try:
            os.startfile(path)
        except Exception: pass

    def _open_folder(self, path):
        try:
            folder = os.path.dirname(os.path.abspath(path))
            os.startfile(folder)
        except Exception: pass

    def _setup_report_tab(self):
        self.tab_report.grid_columnconfigure(0, weight=1)
        self.tab_report.grid_rowconfigure(0, weight=1)
        
        report_text = ctk.CTkTextbox(self.tab_report, font=get_font(family="Consolas", size=12), 
                                     fg_color="#080808", text_color="#00EE00", border_width=1, border_color=COLORS["border"])
        report_text.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        
        report_path = self.session_path / "FORENSIC_REPORT.txt"
        if report_path.exists():
            with open(report_path, "r", encoding="utf-8") as f:
                content = f.read()
            report_text.insert("0.0", content)
        else:
            report_text.insert("0.0", "--- NO REPORT DATA AVAILABLE ---")
        
        report_text.configure(state="disabled")

