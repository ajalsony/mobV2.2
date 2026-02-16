import customtkinter as ctk
from typing import Callable, Optional
from core.adb_handler import ADBHandler

class DeviceFrame(ctk.CTkFrame):
    def __init__(self, master, adb_handler: ADBHandler, on_device_selected: Callable[[str], None], **kwargs):
        super().__init__(master, **kwargs)
        
        self.adb = adb_handler
        self.on_device_selected = on_device_selected
        
        # Grid layout
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1) # Status area expands
        
        # Title
        self.label_title = ctk.CTkLabel(self, text="Device Selection", font=ctk.CTkFont(size=20, weight="bold"))
        self.label_title.grid(row=0, column=0, padx=20, pady=(20, 10), sticky="w")
        
        # Device List Area
        self.frame_list = ctk.CTkFrame(self)
        self.frame_list.grid(row=1, column=0, padx=20, pady=10, sticky="ew")
        self.frame_list.grid_columnconfigure(0, weight=1)
        
        self.combo_devices = ctk.CTkComboBox(self.frame_list, values=[], command=self._on_combo_change)
        self.combo_devices.grid(row=0, column=0, padx=(10, 5), pady=10, sticky="ew")
        
        self.btn_refresh = ctk.CTkButton(self.frame_list, text="Refresh", width=80, command=self.refresh_devices)
        self.btn_refresh.grid(row=0, column=1, padx=(5, 10), pady=10)
        
        self.btn_connect = ctk.CTkButton(self.frame_list, text="Connect", width=80, command=self.connect_device, fg_color="green")
        self.btn_connect.grid(row=0, column=2, padx=(0, 10), pady=10)
        
        # Status Area
        self.frame_status = ctk.CTkFrame(self)
        self.frame_status.grid(row=2, column=0, padx=20, pady=10, sticky="nsew")
        self.frame_status.grid_columnconfigure(1, weight=1)
        
        # Status Labels
        self.lbl_model = self._create_status_row(0, "Model:")
        self.lbl_android = self._create_status_row(1, "Android Version:")
        self.lbl_sdk = self._create_status_row(2, "SDK Version:")
        self.lbl_serial = self._create_status_row(3, "Serial:")
        self.lbl_root = self._create_status_row(4, "Root Status:")
        
        self.refresh_devices()

    def _create_status_row(self, row, label_text):
        lbl_key = ctk.CTkLabel(self.frame_status, text=label_text, font=ctk.CTkFont(weight="bold"))
        lbl_key.grid(row=row, column=0, padx=10, pady=5, sticky="w")
        
        lbl_val = ctk.CTkLabel(self.frame_status, text="-")
        lbl_val.grid(row=row, column=1, padx=10, pady=5, sticky="w")
        return lbl_val

    def refresh_devices(self):
        try:
            devices = self.adb.get_devices()
            if not devices:
                self.combo_devices.set("No devices found")
                self.combo_devices.configure(values=[])
                self.btn_connect.configure(state="disabled")
                return
            
            device_list = [f"{d['model']} ({d['id']})" for d in devices]
            self.combo_devices.configure(values=device_list)
            self.combo_devices.set(device_list[0])
            self.btn_connect.configure(state="normal")
            
        except Exception as e:
            self.combo_devices.set("Error scanning devices")
            print(f"Error refreshing devices: {e}")

    def _on_combo_change(self, choice):
        # Reset status when selection changes until connected
        self._reset_status()

    def _reset_status(self):
        self.lbl_model.configure(text="-")
        self.lbl_android.configure(text="-")
        self.lbl_sdk.configure(text="-")
        self.lbl_serial.configure(text="-")
        self.lbl_root.configure(text="-", text_color=("black", "white"))

    def connect_device(self):
        selection = self.combo_devices.get()
        if not selection or selection == "No devices found":
            return
            
        # Extract ID from "Model (ID)"
        try:
            device_id = selection.split("(")[-1].strip(")")
            self.adb.select_device(device_id)
            
            # Get Info
            info = self.adb.get_device_info()
            is_rooted = self.adb.is_rooted()
            
            self.lbl_model.configure(text=info.get('model', 'Unknown'))
            self.lbl_android.configure(text=info.get('android_version', 'Unknown'))
            self.lbl_sdk.configure(text=info.get('sdk_version', 'Unknown'))
            self.lbl_serial.configure(text=device_id)
            
            if is_rooted:
                self.lbl_root.configure(text="ROOTED", text_color="green")
            else:
                self.lbl_root.configure(text="NOT ROOTED", text_color="orange")
                
            if self.on_device_selected:
                self.on_device_selected(device_id)
                
        except Exception as e:
            print(f"Connection error: {e}")
            self.lbl_model.configure(text="Connection Failed")

