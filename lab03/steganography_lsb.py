from PIL import Image

MAGIC = b"LSB1"
HEADER_BITS = 64  # 4-byte marker + 4-byte payload length


def bytes_to_bits(data):
    return [(byte >> shift) & 1 for byte in data for shift in range(7, -1, -1)]


def bits_to_bytes(bits):
    out = bytearray()
    for start in range(0, len(bits), 8):
        chunk = bits[start:start + 8]
        if len(chunk) != 8:
            break
        value = 0
        for bit in chunk:
            value = (value << 1) | bit
        out.append(value)
    return bytes(out)


def load_rgb(path):
    with Image.open(path) as im:
        return im.convert("RGB")


def capacity_bytes(image):
    return max(0, (image.width * image.height * 3 - HEADER_BITS) // 8)


def hide_message(input_path, output_path, message):
    image = load_rgb(input_path)
    payload = message.encode("utf-8")
    if len(payload) > capacity_bytes(image):
        raise ValueError(f"Повідомлення завелике. Максимум: {capacity_bytes(image)} байт.")
    data = MAGIC + len(payload).to_bytes(4, "big") + payload
    bits = bytes_to_bits(data)
    pixels = list(image.getdata())
    result = []
    pos = 0
    for pixel in pixels:
        channels = list(pixel)
        for i in range(3):
            if pos < len(bits):
                channels[i] = (channels[i] & 0xFE) | bits[pos]
                pos += 1
        result.append(tuple(channels))
    out = Image.new("RGB", image.size)
    out.putdata(result)
    out.save(output_path, "PNG")
    return len(payload), capacity_bytes(image)


def extract_message(image_path):
    image = load_rgb(image_path)
    bits = [channel & 1 for pixel in image.getdata() for channel in pixel]
    header = bits_to_bytes(bits[:HEADER_BITS])
    if len(header) < 8 or header[:4] != MAGIC:
        raise ValueError("Маркер LSB1 не знайдено.")
    length = int.from_bytes(header[4:8], "big")
    payload_bits = bits[HEADER_BITS:HEADER_BITS + length * 8]
    if len(payload_bits) != length * 8:
        raise ValueError("Повідомлення обрізане або файл пошкоджений.")
    return bits_to_bytes(payload_bits).decode("utf-8")


def compare_images(original_path, modified_path):
    a, b = load_rgb(original_path), load_rgb(modified_path)
    if a.size != b.size:
        raise ValueError("Зображення мають різні розміри.")
    changed_pixels = 0
    changed = [0, 0, 0]
    for p, q in zip(a.getdata(), b.getdata()):
        if p != q:
            changed_pixels += 1
        for i in range(3):
            changed[i] += (p[i] != q[i])
    total_pixels = a.width * a.height
    total_channels = total_pixels * 3
    print("\\n--- ПОРІВНЯЛЬНИЙ АНАЛІЗ ---")
    print(f"Розмір: {a.width} x {a.height}")
    print(f"Змінено пікселів: {changed_pixels} / {total_pixels} ({changed_pixels/total_pixels*100:.4f}%)")
    print(f"Змінено значень RGB: {sum(changed)} / {total_channels} ({sum(changed)/total_channels*100:.4f}%)")
    print(f"R: {changed[0]}, G: {changed[1]}, B: {changed[2]}")


def ask(prompt):
    return input(prompt).strip().strip('"')


def main():
    print("=" * 58)
    print("ЛАБОРАТОРНА РОБОТА №3 — LSB-СТЕГАНОГРАФІЯ")
    print("Локальна обробка зображень; дані не надсилаються в інтернет.")
    print("=" * 58)
    while True:
        print("\\n1 — приховати повідомлення")
        print("2 — витягнути повідомлення")
        print("3 — порівняти оригінал і stego-зображення")
        print("4 — місткість зображення")
        print("0 — вихід")
        choice = input("Ваш вибір: ").strip()
        try:
            if choice == "1":
                src = ask("Оригінальне зображення: ")
                dst = ask("Вихідний PNG (наприклад result.png): ")
                msg = input("Текст для приховування: ")
                size, cap = hide_message(src, dst, msg)
                print(f"Збережено: {dst}; повідомлення {size} байт; місткість {cap} байт.")
            elif choice == "2":
                print("\\nПриховане повідомлення:")
                print(extract_message(ask("Stego-зображення: ")))
            elif choice == "3":
                compare_images(ask("Оригінал: "), ask("Stego-зображення: "))
            elif choice == "4":
                im = load_rgb(ask("Зображення: "))
                print(f"Розмір: {im.width} x {im.height}; місткість: {capacity_bytes(im)} байт.")
            elif choice == "0":
                print("Завершення роботи.")
                break
            else:
                print("Невідомий пункт меню.")
        except Exception as exc:
            print(f"Помилка: {exc}")


if __name__ == "__main__":
    main()
