"""Generuje czytelny obraz testowy z dużymi jednolitymi obszarami (efekt ECB)."""
from PIL import Image, ImageDraw, ImageFont
def make_demo(path="demo.png", W=256, H=256):
    img = Image.new("RGB", (W, H), (245, 245, 245))
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 70], fill=(30, 90, 200))          # pasek
    d.ellipse([60, 90, 196, 226], fill=(220, 60, 60))       # koło
    d.rectangle([20, 150, 90, 240], fill=(40, 170, 80))     # prostokąt
    d.polygon([(200, 240), (240, 240), (220, 160)], fill=(250, 210, 40))
    try:
        font = ImageFont.truetype("DejaVuSans-Bold.ttf", 40)
    except Exception:
        font = ImageFont.load_default()
    d.text((20, 15), "PWr E-MEDIA", fill=(255, 255, 255), font=font)
    img.save(path)
    return path
if __name__ == "__main__":
    print(make_demo())
