import customtkinter as ctk
import threading
from typing import Callable, Optional, Dict, List
from datetime import datetime

class ExtractionFrame(ctk.CTkFrame):
    def __init__(self, master, extraction_callback: Callable, **kwargs):
        super().__init__(master, **kwargs)
        
        self.extraction_callback = extraction_callback
        self.is_extracting = False
        self.module_cards = {}  # Store references to cards to update capability
        
        # Grid layout
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)  # Log area expands
        self.grid_rowconfigure(1, weight=1)  # List area expands
        
        # Title
        self.lbl_title = ctk.CTkLabel(self, text="Extraction Modules", font=ctk.CTkFont(size=20, weight="bold"))
        self.lbl_title.grid(row=0, column=0, padx=20, pady=(20, 10), sticky="w")
        
        # Module List Area (Scrollable)
        self.scroll_frame = ctk.CTkScrollableFrame(self, label_text="Available Modules")
        self.scroll_frame.grid(row=1, column=0, padx=20, pady=5, sticky="nsew")
        self.scroll_frame.grid_columnconfigure(0, weight=1)
        self.scroll_frame.grid_columnconfigure(1, weight=1) # 2 columns
        
        # Module Definitions
        self.modules = [
            {"key": "system_info", "name": "System Info", "desc": "Device details, battery, storage", "root": False},
            {"key": "contacts", "name": "Contacts", "desc": "Phone numbers, emails, organizations", "root": False},
            {"key": "call_logs", "name": "Call Logs", "desc": "Incoming, outgoing, missed calls", "root": False},
            {"key": "sms", "name": "SMS Messages", "desc": "Text messages (threaded)", "root": False},
            {"key": "calendar", "name": "Calendar", "desc": "Events, attendees, reminders", "root": False},
            {"key": "apps", "name": "Installed Apps", "desc": "List of apps, permissions, dates", "root": False},
            {"key": "whatsapp", "name": "WhatsApp Media", "desc": "Images/Video from shared storage", "root": False},
            {"key": "files", "name": "Media Files", "desc": "Images, Videos, Documents from SDCard", "root": False},
            {"key": "hidden_artifacts", "name": "Hidden Artifacts", "desc": "Thumbnails, cached images", "root": False},
            {"key": "rooted", "name": "ROOTED DATA", "desc": "Wi-Fi Keys, App DBs (WhatsApp/Telegram), Location", "root": True},
        ]
        
        # Create Cards
        for idx, mod in enumerate(self.modules):
            self._create_module_card(mod, row=idx // 2, col=idx % 2)
            
        # Progress Bar
        self.progress_bar = ctk.CTkProgressBar(self, mode="indeterminate")
        self.progress_bar.grid(row=2, column=0, padx=20, pady=(10, 0), sticky="ew")
        self.progress_bar.set(0)

        # Log Area
        self.txt_log = ctk.CTkTextbox(self, font=ctk.CTkFont(family="Consolas", size=12), height=150)
        self.txt_log.grid(row=3, column=0, padx=20, pady=10, sticky="nsew")
        self.txt_log.insert("0.0", "Waiting for device connection...\n")

    def _create_module_card(self, module: Dict, row: int, col: int):
        card = ctk.CTkFrame(self.scroll_frame)
        card.grid(row=row, column=col, padx=10, pady=10, sticky="nsew")
        
        # Card Header
        lbl_name = ctk.CTkLabel(card, text=module["name"], font=ctk.CTkFont(size=14, weight="bold"))
        lbl_name.pack(padx=10, pady=(10, 5), anchor="w")
        
        # Description
        lbl_desc = ctk.CTkLabel(card, text=module["desc"], font=ctk.CTkFont(size=11), text_color="gray70", wraplength=200)
        lbl_desc.pack(padx=10, pady=(0, 10), anchor="w")
        
        # Status Label
        lbl_status = ctk.CTkLabel(card, text="Waiting...", font=ctk.CTkFont(size=11))
        lbl_status.pack(padx=10, pady=(0, 5), anchor="w")
        
        # Extract Button
        btn_extract = ctk.CTkButton(card, text="Extract This", 
                                   command=lambda m=module["key"]: self.start_extraction([m]),
                                   height=30, width=120)
        btn_extract.pack(padx=10, pady=(0, 10), anchor="e")
        
        # Disable by default until connected
        btn_extract.configure(state="disabled")
        
        # Store references
        self.module_cards[module["key"]] = {
            "btn": btn_extract,
            "lbl_status": lbl_status,
            "requires_root": module["root"]
        }

    def update_status(self, is_rooted: bool):
        """Update module availability based on root status"""
        self.log(f"Device connected. Root Access: {'YES' if is_rooted else 'NO'}")
        
        for key, components in self.module_cards.items():
            requires_root = components["requires_root"]
            btn = components["btn"]
            lbl = components["lbl_status"]
            
            if requires_root and not is_rooted:
                btn.configure(state="disabled", fg_color="gray")
                lbl.configure(text="🔒 Locked (Requires Root)", text_color="red")
            else:
                btn.configure(state="normal", fg_color=("blue", "darkblue")) # customized color?
                if key == "rooted":
                     btn.configure(fg_color="red", hover_color="darkred")
                
                lbl.configure(text="✅ Available", text_color="green")

    def log(self, message):
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.txt_log.insert("end", f"[{timestamp}] {message}\n")
        self.txt_log.see("end")

    def start_extraction(self, modules: List[str]):
        if self.is_extracting:
            self.log("Wait for current extraction to finish!")
            return
            
        self.is_extracting = True
        self.progress_bar.start()
        
        # Disable all buttons during extraction
        for comp in self.module_cards.values():
            comp["btn"].configure(state="disabled")
            
        self.log(f"Starting extraction for: {', '.join(modules)}")
        
        # Threaded execution
        thread = threading.Thread(target=self._run_extraction, args=(modules,))
        thread.start()

    def _run_extraction(self, modules):
        try:
            # Execute callback (which calls Orchestrator)
            self.extraction_callback(
                modules=modules,
                extract_apks=False, # Could add a global toggle for this if needed, defaulting to False for single extractions
                progress_callback=self.log
            )
            self.log("Extraction completed successfully!")
            
        except Exception as e:
            self.log(f"Extraction failed: {str(e)}")
            
        finally:
            self.is_extracting = False
            self.progress_bar.stop()
            self.progress_bar.set(0)
            # Re-enable buttons (respecting root status would require logic, but we can just re-trigger update_status if we had access to is_rooted state here. 
            # Alternatively, just enable all that were enabled before. 
            # Simpler: just enable all, visual glitches acceptable for MVP, OR pass is_rooted stored in class)
            
            # Better approach: We don't store is_rooted, so we might enable rooted modules even if not grounded.
            # Let's add is_rooted property or just blindly enable and user will get error if they click.
            # Actually, let's store `current_is_rooted` in `update_status`.
            self._restore_button_states()

    def _restore_button_states(self):
        # Restore based on stored root status.
        # We need to store 'current_is_rooted'
        if hasattr(self, 'current_is_rooted'):
             self.update_status(self.current_is_rooted)
        else:
             # If never connected (shouldn't happen if extracting), just disable
             pass
             
    # Update update_status to store state
    def update_status(self, is_rooted: bool):
        self.current_is_rooted = is_rooted
        self.log(f"Device connected. Root Access: {'YES' if is_rooted else 'NO'}")
        
        for key, components in self.module_cards.items():
            requires_root = components["requires_root"]
            btn = components["btn"]
            lbl = components["lbl_status"]
            
            if requires_root and not is_rooted:
                btn.configure(state="disabled", fg_color="gray")
                lbl.configure(text="🔒 Locked (Requires Root)", text_color="red")
            else:
                btn.configure(state="normal")
                # Reset colors
                if key == "rooted":
                     btn.configure(fg_color="#CC0000", hover_color="#880000") # Darker red
                else:
                     btn.configure(fg_color=["#3B8ED0", "#1F6AA5"], hover_color=["#36719F", "#144870"]) # Default ctk blue-ish
                
                lbl.configure(text="✅ Available", text_color="green")
