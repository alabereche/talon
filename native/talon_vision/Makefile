CC      := gcc
AR      := ar
CFLAGS  := -O3 -std=c11 -fPIC -Wall -Wextra -Werror
SANFLAGS := -O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer

LIB     := libtalon_vision.a
OBJ     := talon_vision.o
TESTBIN := test_vision
SANBIN  := test_vision_san

.PHONY: all test san verify-png check-nolibm check-abi clean

all: $(LIB)

$(OBJ): talon_vision.c talon_vision.h
	$(CC) $(CFLAGS) -c -o $@ $<

$(LIB): $(OBJ)
	$(AR) rcs $@ $<

$(TESTBIN): test_vision.c $(LIB) talon_vision.h
	$(CC) $(CFLAGS) -o $@ test_vision.c $(LIB)

$(SANBIN): test_vision.c talon_vision.c talon_vision.h
	$(CC) $(SANFLAGS) -o $@ test_vision.c talon_vision.c

check-nolibm: $(LIB)
	@echo "Checking undefined symbols in $(LIB) (must have zero libm symbols)..."
	@if nm -u $(LIB) | grep -E '\b(sqrt|pow|sin|cos|tan|exp|log|floor|ceil|round|fabs|fmod|atan2)[fl]?\b'; then \
		echo "ERROR: libm symbol dependency found!"; exit 1; \
	else \
		echo "[PASS] Zero libm symbols in $(LIB)"; \
	fi

check-abi: $(LIB)
	@echo "Checking exported symbols and C++ header compatibility..."
	@nm -g --defined-only $(LIB)
	@g++ -std=c++17 -Wall -Wextra -Werror -x c++ -fsyntax-only talon_vision.h
	@echo "[PASS] C++ header compatibility verified"

test: $(TESTBIN) check-nolibm check-abi
	./$(TESTBIN)

san: $(SANBIN)
	./$(SANBIN)

verify-png: $(TESTBIN)
	./$(TESTBIN) --export-som .tmp_som_verify.png
	@python3 -c '\
import os, struct, subprocess, zlib; \
from PIL import Image; \
som_fn = ".tmp_som_verify.png"; \
im = Image.open(som_fn); im.load(); \
assert im.size == (1280, 720) and im.mode == "RGBA", f"unexpected {im.size} {im.mode}"; \
print(f"[PASS] PIL decoded C-encoded SoM PNG: {im.size} {im.mode}, {os.path.getsize(som_fn)} bytes"); \
rgb = Image.new("RGB", (137, 89)); \
rgb.putdata([((x*7 + y*3)%256, (x*11 ^ y*5)%256, (x + y*13)%256) for y in range(89) for x in range(137)]); \
rgb.save(".tmp_pil_rgb.png", optimize=True); \
open(".tmp_pil_rgb.raw", "wb").write(rgb.convert("RGBA").tobytes()); \
subprocess.check_call(["./$(TESTBIN)", "--verify-png", ".tmp_pil_rgb.png", ".tmp_pil_rgb.raw", "137", "89"]); \
print("[PASS] C decoded PIL RGB PNG (color_type=2, dynamic Huffman)"); \
rgba = Image.new("RGBA", (141, 93)); \
rgba.putdata([((x*5)%256, (y*7)%256, ((x*y)%256), (255 - (x+y)%256)) for y in range(93) for x in range(141)]); \
rgba.save(".tmp_pil_rgba.png", optimize=True); \
open(".tmp_pil_rgba.raw", "wb").write(rgba.tobytes()); \
subprocess.check_call(["./$(TESTBIN)", "--verify-png", ".tmp_pil_rgba.png", ".tmp_pil_rgba.raw", "141", "93"]); \
print("[PASS] C decoded PIL RGBA PNG (color_type=6, dynamic Huffman)"); \
mk_chunk = lambda tag, data: struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff); \
paeth = lambda a, b, c: (lambda p: a if (abs(p-a) <= abs(p-b) and abs(p-a) <= abs(p-c)) else (b if abs(p-b) <= abs(p-c) else c))(a + b - c); \
W, H = 65, 50; stride = W * 4; \
raw_px = bytes([(x*13 + y*29 + c*71) & 255 for y in range(H) for x in range(W) for c in range(4)]); \
rows = []; \
[rows.append(bytes([y % 5] + [ \
    raw_px[y*stride + i] if (y % 5) == 0 else ( \
    (raw_px[y*stride + i] - (raw_px[y*stride + i - 4] if i >= 4 else 0)) & 255 if (y % 5) == 1 else ( \
    (raw_px[y*stride + i] - (raw_px[(y-1)*stride + i] if y > 0 else 0)) & 255 if (y % 5) == 2 else ( \
    (raw_px[y*stride + i] - (((raw_px[y*stride + i - 4] if i >= 4 else 0) + (raw_px[(y-1)*stride + i] if y > 0 else 0)) >> 1)) & 255 if (y % 5) == 3 else ( \
    (raw_px[y*stride + i] - paeth(raw_px[y*stride + i - 4] if i >= 4 else 0, raw_px[(y-1)*stride + i] if y > 0 else 0, raw_px[(y-1)*stride + i - 4] if (y > 0 and i >= 4) else 0)) & 255)))) \
    for i in range(stride)])) for y in range(H)]; \
filtered = b"".join(rows); \
open(".tmp_all5.raw", "wb").write(raw_px); \
ihdr = struct.pack(">IIBBBBB", W, H, 8, 6, 0, 0, 0); \
cases = [("stored_BTYPE0", 0, zlib.Z_DEFAULT_STRATEGY), ("fixed_BTYPE1", 6, zlib.Z_FIXED), ("dynamic_BTYPE2", 9, zlib.Z_DEFAULT_STRATEGY)]; \
[(lambda name, lvl, strat: ( \
    (lambda zd: ( \
        open(f".tmp_all5_{name}.png", "wb").write(b"\x89PNG\r\n\x1a\n" + mk_chunk(b"IHDR", ihdr) + mk_chunk(b"IDAT", zd[:len(zd)//2]) + mk_chunk(b"IDAT", zd[len(zd)//2:]) + mk_chunk(b"IEND", b"")), \
        subprocess.check_call(["./$(TESTBIN)", "--verify-png", f".tmp_all5_{name}.png", ".tmp_all5.raw", str(W), str(H)]), \
        print(f"[PASS] C decoded 5-filter multi-IDAT PNG ({name})") \
    ))((lambda co: co.compress(filtered) + co.flush())(zlib.compressobj(lvl, zlib.DEFLATED, 15, 8, strat))) \
))(n, l, s) for n, l, s in cases]; \
'
	@rm -f .tmp_*.png .tmp_*.raw

clean:
	rm -f $(OBJ) $(LIB) $(TESTBIN) $(SANBIN) .tmp_*.png .tmp_*.raw
