from reportlab.lib.pagesizes import letter, landscape
from reportlab.pdfgen import canvas
from reportlab.lib import colors

def draw_node(c, x, y, width, height, text, fill_color=colors.white):
    c.setFillColor(fill_color)
    c.setStrokeColor(colors.black)
    c.roundRect(x, y, width, height, 4, fill=1)
    c.setFillColor(colors.black)
    c.drawCentredString(x + width/2, y + height/2 - 4, text)

def draw_arrow(c, x1, y1, x2, y2):
    c.setStrokeColor(colors.black)
    c.line(x1, y1, x2, y2)
    # Simple arrow head
    # c.polygon(...) # skipping complex arrow head for simplicity

def generate_pdf():
    output_path = "RealTimeNIDS_Architecture.pdf"
    c = canvas.Canvas(output_path, pagesize=landscape(letter))
    width, height = landscape(letter)
    
    # Title
    c.setFont("Helvetica-Bold", 24)
    c.drawCentredString(width/2, height - 50, "RealTime NIDS - System Architecture")
    
    # Define layout constants
    center_x = width / 2
    row_height = 80
    start_y = height - 120
    box_w = 120
    box_h = 40
    
    c.setFont("Helvetica", 12)
    
    # Row 1: Traffic -> Sniffer
    # Model: Top-Down flow
    
    # 1. Traffic
    y_traffic = start_y
    draw_node(c, center_x - 200, y_traffic, box_w, box_h, "Network Traffic", colors.lightgrey)
    
    # 2. Sniffer
    y_sniffer = y_traffic
    draw_node(c, center_x, y_sniffer, box_w, box_h, "Packet Sniffer", colors.lightblue)
    
    draw_arrow(c, center_x - 80, y_traffic + 20, center_x, y_sniffer + 20)
    
    # 3. Model Engine
    y_ml = y_sniffer - row_height
    draw_node(c, center_x, y_ml, box_w, box_h, "ML Model", colors.lavender)
    
    draw_arrow(c, center_x + box_w/2, y_sniffer, center_x + box_w/2, y_ml + box_h)
    
    # 4. Database
    y_db = y_ml - row_height
    draw_node(c, center_x, y_db, box_w, box_h, "SQLite DB", colors.lightgreen)
    
    draw_arrow(c, center_x + box_w/2, y_ml, center_x + box_w/2, y_db + box_h)
    
    # 5. Dashboard (Views)
    y_dash = y_db - row_height
    draw_node(c, center_x, y_dash, box_w, box_h, "Django Dashboard", colors.wheat)
    
    draw_arrow(c, center_x + box_w/2, y_db, center_x + box_w/2, y_dash + box_h)
    
    # 6. Output Elements (Map, Stream)
    y_out = y_dash - row_height
    draw_node(c, center_x - 150, y_out, box_w, box_h, "Threat Map", colors.wheat)
    draw_node(c, center_x, y_out, box_w, box_h, "Live Stream", colors.wheat)
    draw_node(c, center_x + 150, y_out, box_w, box_h, "Statistics", colors.wheat)
    
    # Arrows to outputs
    # From Dashboard center bottom to outputs
    start_arrow_x = center_x + box_w/2
    start_arrow_y = y_dash
    
    # To Map
    c.line(start_arrow_x, start_arrow_y, center_x - 150 + box_w/2, y_out + box_h)
    # To Stream
    c.line(start_arrow_x, start_arrow_y, center_x + box_w/2, y_out + box_h)
    # To Stats
    c.line(start_arrow_x, start_arrow_y, center_x + 150 + box_w/2, y_out + box_h)
    
    
    # User
    y_user = y_dash
    draw_node(c, center_x + 250, y_user, box_w, box_h, "User/Admin", colors.lightgrey)
    draw_arrow(c, center_x + 250, y_user + 20, center_x + box_w, y_dash + 20)
    
    c.save()
    print(f"PDF generated: {output_path}")

if __name__ == '__main__':
    generate_pdf()
