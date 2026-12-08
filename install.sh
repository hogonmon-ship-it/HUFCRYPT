#!/bin/bash

# Цвета для вывода
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Определяем папку с исходниками (по умолчанию текущая, либо переданная аргументом)
SRC_DIR="${1:-.}"
LOCAL_BIN="$HOME/.local/bin"
SYSTEM_BIN="/usr/local/bin"

FILES=("hufcrypt.py" "utils.py" "huf.py" "huf6.py" "huf7.py" "compressor.py" "arch.py" "tester.py")

echo -e "${CYAN}=== HUFCRYPT Installer ===${NC}"

# 1. Проверка наличия исходников
if [ ! -f "$SRC_DIR/hufcrypt.py" ]; then
    echo -e "${RED}[!] Error: hufcrypt.py not found in '$SRC_DIR'${NC}"
    echo "Usage: $0 [path_to_source_dir]"
    exit 1
fi

# 2. Очистка старых версий
echo -e "${YELLOW}[*] Removing old versions...${NC}"
for f in "${FILES[@]}"; do
    rm -f "$LOCAL_BIN/$f"
    rm -f "$LOCAL_BIN/${f%.py}" # Удаляем и без .py на случай старых версий
    sudo rm -f "$SYSTEM_BIN/$f" 2>/dev/null
    sudo rm -f "$SYSTEM_BIN/${f%.py}" 2>/dev/null
done
hash -r

# 3. Установка в пользовательскую папку (~/.local/bin)
echo -e "${YELLOW}[*] Installing to $LOCAL_BIN...${NC}"
mkdir -p "$LOCAL_BIN"
for f in "${FILES[@]}"; do
    cp "$SRC_DIR/$f" "$LOCAL_BIN/"
done

# Переименовываем главный скрипт
mv "$LOCAL_BIN/hufcrypt.py" "$LOCAL_BIN/hufcrypt"
chmod +x "$LOCAL_BIN/hufcrypt"
# Даем права на чтение остальным модулям
chmod 644 "$LOCAL_BIN"/*.py

# 4. Установка в системную папку (/usr/local/bin)
echo -e "${YELLOW}[*] Installing to $SYSTEM_BIN (requires sudo)...${NC}"
for f in "${FILES[@]}"; do
    sudo cp "$SRC_DIR/$f" "$SYSTEM_BIN/"
done

# Переименовываем главный скрипт в системной папке
sudo mv "$SYSTEM_BIN/hufcrypt.py" "$SYSTEM_BIN/hufcrypt"
sudo chmod +x "$SYSTEM_BIN/hufcrypt"
sudo chmod 644 "$SYSTEM_BIN"/*.py

hash -r

# 5. Проверка
echo -e "${YELLOW}[*] Verifying installation...${NC}"
if command -v hufcrypt >/dev/null 2>&1; then
    echo -e "${GREEN}[+] Installation successful!${NC}"
    echo -e "Version: $(hufcrypt -ver)"
else
    echo -e "${RED}[!] Something went wrong. 'hufcrypt' command not found.${NC}"
    echo -e "${YELLOW}Make sure $LOCAL_BIN or $SYSTEM_BIN is in your PATH.${NC}"
    exit 1
fi