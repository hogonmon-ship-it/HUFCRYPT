#!/bin/bash

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
CYAN='\033[0;36m'
NC='\033[0m'

SRC_DIR="${1:-.}"
LOCAL_BIN="$HOME/.local/bin"
SYSTEM_BIN="/usr/local/bin"

FILES=("hufcrypt.py" "hcfm.py" "utils.py" "huf.py" "huf6.py" "huf7.py" "huf8.py" "compressor.py" "arch.py" "tester.py" "tui.py" "hcfm_tui.py" "hcfm_editor.py" "hcfm_sftp.py")

echo -e "${CYAN}=== HUFCRYPT Installer ===${NC}"

if [ ! -f "$SRC_DIR/hufcrypt.py" ]; then
    echo -e "${RED}[!] Error: hufcrypt.py not found in '$SRC_DIR'${NC}"
    exit 1
fi

# Проверка и установка зависимостей
echo -e "${YELLOW}[*] Checking Python dependencies...${NC}"
if ! python3 -c "import argon2, cryptography, zstandard, paramiko" &> /dev/null; then
    echo -e "${YELLOW}[!] Installing missing pip packages...${NC}"
    pip install argon2-cffi cryptography zstandard paramiko --break-system-packages 2>/dev/null || \
    pip install argon2-cffi cryptography zstandard paramiko 2>/dev/null || \
    echo -e "${RED}[!] Failed to install dependencies. Please install them manually.${NC}"
fi

echo -e "${YELLOW}[*] Removing old versions...${NC}"
for f in "${FILES[@]}"; do
    rm -f "$LOCAL_BIN/$f" "$LOCAL_BIN/${f%.py}"
    sudo rm -f "$SYSTEM_BIN/$f" "$SYSTEM_BIN/${f%.py}" 2>/dev/null
done
hash -r

echo -e "${YELLOW}[*] Installing to $LOCAL_BIN...${NC}"
mkdir -p "$LOCAL_BIN"
for f in "${FILES[@]}"; do
    cp "$SRC_DIR/$f" "$LOCAL_BIN/"
done
mv "$LOCAL_BIN/hufcrypt.py" "$LOCAL_BIN/hufcrypt"
mv "$LOCAL_BIN/hcfm.py" "$LOCAL_BIN/hcfm"
chmod +x "$LOCAL_BIN/hufcrypt" "$LOCAL_BIN/hcfm"
for f in "${FILES[@]:2}"; do chmod 644 "$LOCAL_BIN/$f"; done

echo -e "${YELLOW}[*] Installing to $SYSTEM_BIN (requires sudo)...${NC}"
for f in "${FILES[@]}"; do
    sudo cp "$SRC_DIR/$f" "$SYSTEM_BIN/"
done
sudo mv "$SYSTEM_BIN/hufcrypt.py" "$SYSTEM_BIN/hufcrypt"
sudo mv "$SYSTEM_BIN/hcfm.py" "$SYSTEM_BIN/hcfm"
sudo chmod +x "$SYSTEM_BIN/hufcrypt" "$SYSTEM_BIN/hcfm"
for f in "${FILES[@]:2}"; do sudo chmod 644 "$SYSTEM_BIN/$f"; done

hash -r

echo -e "${YELLOW}[*] Verifying installation...${NC}"
if command -v hufcrypt >/dev/null 2>&1 && command -v hcfm >/dev/null 2>&1; then
    echo -e "${GREEN}[+] Installation successful!${NC}"
    hufcrypt -v
    hcfm -v
else
    echo -e "${RED}[!] Something went wrong. 'hufcrypt' or 'hcfm' command not found.${NC}"
    exit 1
fi
