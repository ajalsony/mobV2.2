import customtkinter as ctk
import threading
from typing import Callable, Optional
from datetime import datetime

class ExtractionFrame(ctk.CTkFrame):
    def __init__(self, master, extraction_callback: Callable, **kwargs):
        super().__init__(master, **kwargs)
        
        self.extraction_callback = extraction_callback
        self.is_extracting = False
        
        # Grid layout
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)  # Log area expands
        
        # Title
        self.lbl_title = ctk.CTkLabel(self, text="Extraction Options", font=ctk.CTkFont(size=20, weight="bold"))
        self.lbl_title.grid(row=0, column=0, padx=20, pady=(20, 10), sticky="w")
        
        # Options Frame
        self.frame_options = ctk.CTkFrame(self)
        self.frame_options.grid(row=1, column=0, padx=20, pady=5, sticky="ew")
        
        # Checkboxes
        self.checkboxes = {}
        options = [
            ("system_info", "System Info"),
            ("contacts", "Contacts"),
            ("call_logs", "Call Logs"),
            ("sms", "SMS Messages"),
            ("calendar", "Calendar"),
            ("apps", "Installed Apps"),
            ("whatsapp", "WhatsApp Media"),
            ("hidden_artifacts", "Hidden Artifacts"),
            ("files", "Media Files (Images/Video/Docs)")
        ]
        
        for idx, (key, text) in enumerate(options):
            var = ctk.BooleanVar(value=True)
            cb = ctk.CTkCheckBox(self.frame_options, text=text, variable=var)
            cb.grid(row=idx // 3, column=idx % 3, padx=10, pady=10, sticky="w")
            self.checkboxes[key] = var
            
        # Additional Options
        self.var_apks = ctk.BooleanVar(value=False)
        self.cb_apks = ctk.CTkCheckBox(self.frame_options, text="Extract APKs (Large)", variable=self.var_apks)
        self.cb_apks.grid(row=3, column=0, columnspan=3, padx=10, pady=(10, 5), sticky="w")
        
        # Controls Frame
        self.frame_controls = ctk.CTkFrame(self, fg_color="transparent")
        self.frame_controls.grid(row=2, column=0, padx=20, pady=10, sticky="ew")
        
        self.btn_start = ctk.CTkButton(self.frame_controls, text="START EXTRACTION", 
                                      command=self.start_extraction,
                                      font=ctk.CTkFont(weight="bold"),
                                      height=40, fg_color="red")
        self.btn_start.pack(side="left", fill="x", expand=True, padx=5)
        
        self.progress_bar = ctk.CTkProgressBar(self.frame_controls)
        self.progress_bar.pack(side="left", fill="x", expand=True, padx=5)
        self.progress_bar.set(0)
        
        # Log Area
        self.txt_log = ctk.CTkTextbox(self, font=ctk.CTkFont(family="Consolas", size=12))
        self.txt_log.grid(row=3, column=0, padx=20, pady=10, sticky="nsew")
        self.txt_log.insert("0.0", "Ready to extract...\n")

    def log(self, message):
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.txt_log.insert("end", f"[{timestamp}] {message}\n")
        self.txt_log.see("end")

    def start_extraction(self):
        if self.is_extracting:
            return
            
        selected_modules = [key for key, var in self.checkboxes.items() if var.get()]
        
        if not selected_modules:
            self.log("Error: No extraction modules selected!")
            return
            
        self.is_extracting = True
        self.btn_start.configure(state="disabled", text="EXTRACTING...")
        self.progress_bar.start()
        
        self.log(f"Starting extraction for: {', '.join(selected_modules)}")
        
        # Threaded execution
        thread = threading.Thread(target=self._run_extraction, args=(selected_modules,))
        thread.start()

    def _run_extraction(self, modules):
        try:
            # Execute callback (which calls Orchestrator)
            self.extraction_callback(
                modules=modules,
                extract_apks=self.var_apks.get(),
                progress_callback=self.log
            )
            self.log("Extraction completed successfully!")
            
        except Exception as e:
            self.log(f"Extraction failed: {str(e)}")
            
        finally:
            self.is_extracting = False
            self.btn_start.configure(state="normal", text="START EXTRACTION")
            self.progress_bar.stop()
            self.progress_bar.set(1)

