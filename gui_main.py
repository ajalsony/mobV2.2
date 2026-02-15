#!/usr/bin/env python3
"""
Mobile Forensic Tool v2.0 - GUI Launcher
"""
import sys
from pathlib import Path
import customtkinter as ctk

# Add src directory to path
project_root = Path(__file__).parent.resolve()
src_path = project_root / "src"
sys.path.insert(0, str(src_path))

try:
    from ui.gui_app import ForensicApp
except ImportError as e:
    print(f"Error importing UI components: {e}")
    print(f"Python path: {sys.path}")
    sys.exit(1)

def main():
    ctk.set_appearance_mode("System")  # Modes: "System" (standard), "Dark", "Light"
    ctk.set_default_color_theme("blue")  # Themes: "blue" (standard), "green", "dark-blue"
    
    app = ForensicApp()
    app.mainloop()

if __name__ == "__main__":
    main()
