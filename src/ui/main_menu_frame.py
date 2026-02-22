import customtkinter as ctk
from ui.theme import COLORS, get_font, apply_card_style

class MainMenuFrame(ctk.CTkFrame):
    def __init__(self, master, on_select_category, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        
        self.on_select_category = on_select_category
        
        self.grid_columnconfigure((0, 1, 2), weight=1)
        self.grid_rowconfigure((0, 1), weight=1)
        
        # Categories mapping to icons/labels in UFED style
        categories = [
            {"id": "mobile", "label": "Mobile Device", "icon": "📱", "desc": "Phone, Tablet, GPS"},
            {"id": "sim", "label": "SIM Card", "icon": "💳", "desc": "Subscriber Data"},
            {"id": "cloud", "label": "Cloud", "icon": "☁️", "desc": "Account Pick-up"},
            {"id": "storage", "label": "External Storage", "icon": "💾", "desc": "USB, SD Card"},
            {"id": "generic", "label": "Generic Android", "icon": "🤖", "desc": "ADB/Manual"},
            {"id": "camera", "label": "Camera", "icon": "📷", "desc": "Visual Extraction"}
        ]
        
        for idx, cat in enumerate(categories):
            self._create_category_tile(cat, row=idx // 3, col=idx % 3)

    def _create_category_tile(self, cat, row, col):
        tile = ctk.CTkFrame(self, cursor="hand2")
        tile.grid(row=row, column=col, padx=15, pady=15, sticky="nsew")
        apply_card_style(tile)
        
        # Make the whole tile clickable
        tile.bind("<Button-1>", lambda e: self.on_select_category(cat["id"]))
        
        lbl_icon = ctk.CTkLabel(tile, text=cat["icon"], font=get_font(size=48))
        lbl_icon.pack(pady=(30, 10))
        lbl_icon.bind("<Button-1>", lambda e: self.on_select_category(cat["id"]))
        
        lbl_text = ctk.CTkLabel(tile, text=cat["label"].upper(), 
                                font=get_font(size=16, weight="bold"))
        lbl_text.pack(pady=5)
        lbl_text.bind("<Button-1>", lambda e: self.on_select_category(cat["id"]))
        
        lbl_desc = ctk.CTkLabel(tile, text=cat["desc"], font=get_font(size=12), text_color=COLORS["text_dim"])
        lbl_desc.pack(pady=(0, 30))
        lbl_desc.bind("<Button-1>", lambda e: self.on_select_category(cat["id"]))
        
        # Hover effects
        def on_enter(e):
            tile.configure(border_color=COLORS["primary"], border_width=2)
        def on_leave(e):
            tile.configure(border_color=COLORS["border"], border_width=1)
            
        tile.bind("<Enter>", on_enter)
        tile.bind("<Leave>", on_leave)
