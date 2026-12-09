#!/bin/bash

# Цвета
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
RED='\033[0;31m'
NC='\033[0m'

APP_NAME="hufcrypt"
# Папка с исходниками (по умолчанию текущая)
SRC_DIR="${1:-.}"

# Проверка, что файл существует
if [ ! -f "$SRC_DIR/hufcrypt.py" ]; then
    echo -e "${RED}[!] Error: hufcrypt.py not found in '$SRC_DIR'${NC}"
    exit 1
fi

# АВТОМАТИЧЕСКОЕ ОПРЕДЕЛЕНИЕ ВЕРСИИ ИЗ hufcrypt.py
# Ищем строку VERSION = "..." и вытаскиваем оттуда цифры
RAW_VERSION=$(grep -E '^VERSION = "v' "$SRC_DIR/hufcrypt.py" | cut -d'"' -f2)
if [ -z "$RAW_VERSION" ]; then
    echo -e "${RED}[!] Error: Could not find VERSION variable in hufcrypt.py${NC}"
    exit 1
fi

# Убираем букву 'v' для имен пакетов (Debian не любит буквы в начале версии)
VERSION="${RAW_VERSION#v}" 
OUT_DIR="release_build"

echo -e "${CYAN}=== Building Release ${RAW_VERSION} ===${NC}"

# Очистка предыдущей сборки
rm -rf build_temp
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"
mkdir -p build_temp

# Копируем исходники во временную папку
cp "$SRC_DIR"/*.py build_temp/
cp "$SRC_DIR/install.sh" build_temp/ 2>/dev/null

# =====================================================================
# 1. СБОРКА .ZIP И .TAR.XZ (Для Windows и macOS)
# =====================================================================
echo -e "${YELLOW}[*] Building Source Archives (zip, tar.xz)...${NC}"
cd build_temp
zip -r "../$OUT_DIR/${APP_NAME}_${RAW_VERSION}_universal.zip" . > /dev/null
tar -cJf "../$OUT_DIR/${APP_NAME}_${RAW_VERSION}_universal.tar.xz" . > /dev/null
cd ..

# =====================================================================
# 2. СБОРКА .DEB (Debian / Ubuntu)
# =====================================================================
echo -e "${YELLOW}[*] Building .deb package...${NC}"
DEB_ROOT="build_temp/deb_pkg"
mkdir -p "$DEB_ROOT/DEBIAN"
mkdir -p "$DEB_ROOT/usr/bin"
mkdir -p "$DEB_ROOT/usr/lib/$APP_NAME"

cp "$SRC_DIR"/*.py "$DEB_ROOT/usr/lib/$APP_NAME/"

cat > "$DEB_ROOT/usr/bin/$APP_NAME" << EOF
#!/bin/bash
export PYTHONPATH="/usr/lib/$APP_NAME:\$PYTHONPATH"
exec python3 /usr/lib/$APP_NAME/hufcrypt.py "\$@"
EOF
chmod +x "$DEB_ROOT/usr/bin/$APP_NAME"

cat > "$DEB_ROOT/DEBIAN/control" << EOF
Package: $APP_NAME
Version: $VERSION
Section: utils
Priority: optional
Architecture: all
Depends: python3
Maintainer: Your Name <your.email@example.com>
Description: All-in-one Crypto & Archiver
 Multi-format compression and encryption tool based on Huffman coding.
EOF

dpkg-deb --build "$DEB_ROOT" "$OUT_DIR/${APP_NAME}_${RAW_VERSION}_all.deb" > /dev/null

# =====================================================================
# 3. СБОРКА .PKG.TAR.ZST (Arch Linux)
# =====================================================================
echo -e "${YELLOW}[*] Building Arch Linux package...${NC}"
ARCH_ROOT="build_temp/arch_pkg"
mkdir -p "$ARCH_ROOT/usr/bin"
mkdir -p "$ARCH_ROOT/usr/lib/$APP_NAME"

cp "$SRC_DIR"/*.py "$ARCH_ROOT/usr/lib/$APP_NAME/"
cat > "$ARCH_ROOT/usr/bin/$APP_NAME" << EOF
#!/bin/bash
export PYTHONPATH="/usr/lib/$APP_NAME:\$PYTHONPATH"
exec python3 /usr/lib/$APP_NAME/hufcrypt.py "\$@"
EOF
chmod +x "$ARCH_ROOT/usr/bin/$APP_NAME"

cat > "$ARCH_ROOT/.PKGINFO" << EOF
pkgname = $APP_NAME
pkgver = $VERSION-1
pkgdesc = All-in-one Crypto & Archiver
url = https://github.com/yourusername/$APP_NAME
builddate = $(date +%s)
packager = Your Name <your.email@example.com>
size = $(du -sk "$ARCH_ROOT" | cut -f1)
arch = any
license = MIT
depend = python
EOF

cd "$ARCH_ROOT"
tar -I zstd -cf "../../$OUT_DIR/${APP_NAME}-${RAW_VERSION}-1-any.pkg.tar.zst" .PKGINFO usr/
cd - > /dev/null

# Очистка
rm -rf build_temp

echo -e "\n${GREEN}[+] Release Build Successful!${NC}"
echo -e "Files saved in ${CYAN}$OUT_DIR/${NC}:"
ls -lh "$OUT_DIR"
