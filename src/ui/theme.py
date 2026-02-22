import customtkinter as ctk

# Cellebrite UFED Inspired Color Palette
COLORS = {
    "bg_dark": "#121212",        # Main background
    "bg_surface": "#1E1E1E",     # Card/Panel background
    "primary": "#00AEEF",        # Cellebrite Blue
    "primary_hover": "#0088CC",
    "text_main": "#FFFFFF",
    "text_dim": "#B0B0B0",
    "success": "#4CAF50",
    "error": "#F44336",
    "warning": "#FF9800",
    "border": "#333333"
}

def get_font(size=14, weight="normal", slant="roman", family="Segoe UI"):
    return ctk.CTkFont(family=family, size=size, weight=weight, slant=slant)

def apply_button_style(button):
    button.configure(
        fg_color=COLORS["primary"],
        hover_color=COLORS["primary_hover"],
        text_color=COLORS["text_main"],
        corner_radius=4,
        font=get_font(size=14, weight="bold")
    )

def apply_card_style(frame):
    frame.configure(
        fg_color=COLORS["bg_surface"],
        border_width=1,
        border_color=COLORS["border"],
        corner_radius=8
    )
