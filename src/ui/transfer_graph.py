import customtkinter as ctk
import time
from collections import deque

class TransferGraph(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, **kwargs)
        
        self.max_points = 50
        self.data_points = deque([0] * self.max_points, maxlen=self.max_points)
        self.last_update_time = time.time()
        self.current_speed = 0
        
        # Grid layout
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        
        # Label/Header
        self.label_speed = ctk.CTkLabel(self, text="Extraction Rate: 0.00 MB/s", 
                                        font=ctk.CTkFont(size=12, weight="bold"))
        self.label_speed.grid(row=0, column=0, padx=10, pady=(5, 0), sticky="w")
        
        # Canvas for the graph
        self.canvas = ctk.CTkCanvas(self, bg="#1a1a1a", highlightthickness=0)
        self.canvas.grid(row=1, column=0, padx=10, pady=10, sticky="nsew")
        
        # Binding resize
        self.canvas.bind("<Configure>", self._draw_graph)
        
    def add_data_point(self, speed_mbps):
        """Add a new speed data point and redraw the graph"""
        self.data_points.append(speed_mbps)
        self.current_speed = speed_mbps
        self.label_speed.configure(text=f"Extraction Rate: {speed_mbps:.2f} MB/s")
        self._draw_graph()
        
    def _draw_graph(self, event=None):
        self.canvas.delete("all")
        
        width = self.canvas.winfo_width()
        height = self.canvas.winfo_height()
        
        if width < 10 or height < 10:
            return
            
        # Draw grid lines
        for i in range(1, 4):
            y = (height / 4) * i
            self.canvas.create_line(0, y, width, y, fill="#333333", dash=(4, 4))
            
        # Calculate scaling
        max_val = max(self.data_points) if any(self.data_points) else 10
        max_val = max(max_val, 1) # Avoid division by zero
        
        # Scale for padding
        max_val *= 1.2 
        
        # Points calculation
        points = []
        step = width / (self.max_points - 1)
        
        for i, val in enumerate(self.data_points):
            x = i * step
            # standard Y is top-down, so invert it
            y = height - (val / max_val * height)
            points.append((x, y))
            
        # Draw the area under the graph
        if len(points) > 1:
            area_points = [(0, height)] + points + [(width, height)]
            # Flatten list of tuples
            flat_area = [coord for pt in area_points for coord in pt]
            self.canvas.create_polygon(flat_area, fill="#1f538d", stipple="gray25", outline="")
            
            # Draw the line
            flat_line = [coord for pt in points for coord in pt]
            self.canvas.create_line(flat_line, fill="#3b8ed0", width=2, smooth=True)
            
        # Draw current speed indicator at the end
        if points:
            last_x, last_y = points[-1]
            self.canvas.create_oval(last_x-3, last_y-3, last_x+3, last_y+3, fill="#3b8ed0", outline="white")
