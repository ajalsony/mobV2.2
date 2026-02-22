import customtkinter as ctk
from typing import Callable, Optional
from core.adb_handler import ADBHandler
from ui.theme import COLORS, get_font, apply_button_style, apply_card_style

class DeviceFrame(ctk.CTkFrame):
    def __init__(self, master, adb_handler: ADBHandler, on_device_selected: Callable[[str], None], **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        
        self.adb = adb_handler
        self.on_device_selected = on_device_selected
        
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        
        # Central Discovery Card
        self.main_card = ctk.CTkFrame(self)
        self.main_card.grid(row=0, column=0, padx=100, pady=50, sticky="nsew")
        apply_card_style(self.main_card)
        self.main_card.grid_columnconfigure(0, weight=1)
        
        # Icon and Message
        self.icon_label = ctk.CTkLabel(self.main_card, text="🔍", font=get_font(size=64))
        self.icon_label.pack(pady=(40, 10))
        
        self.title_label = ctk.CTkLabel(self.main_card, text="CONNECT TARGET DEVICE", 
                                        font=get_font(size=20, weight="bold"))
        self.title_label.pack(pady=5)
        
        self.info_label = ctk.CTkLabel(self.main_card, 
                                       text="Ensure USB Debugging is enabled on the device.\nConnect the device via high-quality data cable.",
                                       font=get_font(size=12), text_color=COLORS["text_dim"])
        self.info_label.pack(pady=(0, 30))
        
        # Selection Area
        self.selection_frame = ctk.CTkFrame(self.main_card, fg_color="transparent")
        self.selection_frame.pack(padx=50, pady=20, fill="x")
        
        self.combo_devices = ctk.CTkComboBox(self.selection_frame, values=[], 
                                             height=45, font=get_font(size=14),
                                             fg_color=COLORS["bg_dark"], border_color=COLORS["border"],
                                             button_color=COLORS["primary"], button_hover_color=COLORS["primary_hover"])
        self.combo_devices.pack(side="left", padx=(0, 10), fill="x", expand=True)
        
        self.btn_refresh = ctk.CTkButton(self.selection_frame, text="RERUN DISCOVERY", width=160, height=45,
                                         command=self.refresh_devices, fg_color=COLORS["border"],
                                         text_color=COLORS["text_main"], hover_color=COLORS["bg_dark"])
        self.btn_refresh.pack(side="left", padx=5)
        
        self.btn_connect = ctk.CTkButton(self.selection_frame, text="CONTINUE", width=160, height=45,
                                         command=self.connect_device)
        apply_button_style(self.btn_connect)
        self.btn_connect.pack(side="left", padx=5)
        
        # Info Grid (Hidden until device selected)
        self.info_container = ctk.CTkFrame(self.main_card, fg_color="transparent")
        self.info_container.pack(padx=50, pady=(20, 40), fill="both", expand=True)
        
        self.stats = {}
        fields = [
            ("model", "MODEL", 0, 0),
            ("android", "OS VERSION", 0, 1),
            ("serial", "SERIAL", 1, 0),
            ("root", "ROOT STATUS", 1, 1)
        ]
        
        for key, label, r, c in fields:
            self._create_stat_card(self.info_container, key, label, r, c)
            
        self.refresh_devices()

    def _create_stat_card(self, master, key, label, row, col):
        card = ctk.CTkFrame(master, fg_color=COLORS["bg_dark"], corner_radius=4, border_width=1, border_color=COLORS["border"])
        card.grid(row=row, column=col, padx=5, pady=5, sticky="nsew")
        master.grid_columnconfigure(col, weight=1)
        
        lbl_title = ctk.CTkLabel(card, text=label, font=get_font(size=10, weight="bold"), text_color=COLORS["primary"])
        lbl_title.pack(padx=15, pady=(10, 0), anchor="w")
        
        lbl_val = ctk.CTkLabel(card, text="-", font=get_font(size=14, family="Consolas"))
        lbl_val.pack(padx=15, pady=(0, 15), anchor="w")
        
        self.stats[key] = lbl_val

    def refresh_devices(self):
        try:
            devices = self.adb.get_devices()
            if not devices:
                self.combo_devices.set("No devices detected")
                self.combo_devices.configure(values=[])
                self.btn_connect.configure(state="disabled")
                return
            
            device_list = [f"{d['model']} ({d['id']})" for d in devices]
            self.combo_devices.configure(values=device_list)
            self.combo_devices.set(device_list[0])
            self.btn_connect.configure(state="normal")
        except Exception:
            self.combo_devices.set("Discovery Error")

    def connect_device(self):
        selection = self.combo_devices.get()
        if not selection or "detected" in selection:
            return
            
        try:
            device_id = selection.split("(")[-1].strip(")")
            self.adb.select_device(device_id)
            info = self.adb.get_device_info()
            is_rooted = self.adb.is_rooted()
            
            self.stats["model"].configure(text=info.get('model', 'Unknown'))
            self.stats["android"].configure(text=f"Android {info.get('android_version', '?')}")
            self.stats["serial"].configure(text=device_id)
            
            if is_rooted:
                self.stats["root"].configure(text="ROOTED / FULL ACCESS", text_color=COLORS["success"])
            else:
                self.stats["root"].configure(text="UNROOTED / LIMITED", text_color=COLORS["warning"])
                
            if self.on_device_selected:
                # Add a small delay for visual feedback
                self.after(1000, lambda: self.on_device_selected(device_id))
        except Exception as e:
            self.stats["model"].configure(text="Connection Error", text_color=COLORS["error"])



