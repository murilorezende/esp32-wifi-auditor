#!/usr/bin/env bash
#
# Compila e grava o firmware no ESP32 via PlatformIO.
# Uso:
#   ./scripts/flash.sh            # detecta a porta automaticamente
#   ./scripts/flash.sh /dev/ttyUSB0
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if ! command -v pio >/dev/null 2>&1; then
  echo "ERRO: PlatformIO (pio) nao encontrado."
  echo "Instale com:  pip install platformio   (ou use a extensao do VS Code)"
  exit 1
fi

PORT="${1:-}"

echo ">> Compilando..."
pio run

echo ">> Gravando no ESP32..."
if [ -n "$PORT" ]; then
  pio run -t upload --upload-port "$PORT"
else
  pio run -t upload
fi

echo ">> Abrindo monitor serial (Ctrl+C para sair)..."
pio device monitor -b 115200
