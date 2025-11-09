#!/bin/bash
set -e

MBEDTLS_VER="2.28.5"
MBEDTLS_DIR="mbedtls-${MBEDTLS_VER}"
STATIC_LIB="${MBEDTLS_DIR}/library/libmbedtls.a"

# === Auto-load emsdk ===
if [ -d "./emsdk" ]; then
    echo "🌐 Setting up Emscripten environment from ./emsdk..."
    source ./emsdk/emsdk_env.sh > /dev/null
else
    echo "❌ ./emsdk not found! Please make sure it's installed and extracted."
    exit 1
fi

# 🔍 Auto-detect emcc and em++
EMCC=$(command -v emcc)
EMXX=$(command -v em++)

if [ -z "$EMCC" ] || [ -z "$EMXX" ]; then
    echo "❌ emcc or em++ not found even after sourcing emsdk! 😭"
    exit 1
fi

echo "✅ emcc found at: $EMCC"
echo "✅ em++ found at: $EMXX"

# === Build mbedTLS if needed ===
echo "🔍 Checking mbedTLS..."
if [ ! -f "$STATIC_LIB" ]; then
    if [ ! -d "$MBEDTLS_DIR" ]; then
        echo "📦 Downloading mbedTLS $MBEDTLS_VER..."
        curl -L -o mbedtls.tar.gz "https://github.com/Mbed-TLS/mbedtls/archive/refs/tags/v${MBEDTLS_VER}.tar.gz"
        tar -xzf mbedtls.tar.gz
        rm mbedtls.tar.gz
    fi

    # Copy config.h if missing
    if [ ! -f "$MBEDTLS_DIR/include/mbedtls/config.h" ]; then
        echo "🧩 Copying default config.h..."
        cp "$MBEDTLS_DIR/include/mbedtls/mbedtls_config.h" "$MBEDTLS_DIR/include/mbedtls/config.h" 2>/dev/null || \
        cp "$MBEDTLS_DIR/configs/config-mini-tls1_2.h" "$MBEDTLS_DIR/include/mbedtls/config.h" || \
        cp "$MBEDTLS_DIR/configs/config-default.h" "$MBEDTLS_DIR/include/mbedtls/config.h"
    fi

    echo "🔧 Compiling mbedTLS C sources..."
    cd "$MBEDTLS_DIR/library"
    "$EMCC" -O3 -I../include -c *.c
    cd ../..

    echo "📦 Creating libmbedtls.a static library..."
    emar rcs "$STATIC_LIB" "$MBEDTLS_DIR/library/"*.o
else
    echo "✅ mbedTLS already compiled. Skipping..."
fi

# === Download nlohmann/json.hpp ===
JSON_DIR="include/nlohmann"
JSON_HEADER="$JSON_DIR/json.hpp"

echo "🔍 Checking for nlohmann/json.hpp..."
if [ ! -f "$JSON_HEADER" ]; then
    echo "📥 Downloading nlohmann/json.hpp..."
    mkdir -p "$JSON_DIR"
    curl -L -o "$JSON_HEADER" "https://github.com/nlohmann/json/releases/download/v3.12.0/json.hpp"
else
    echo "✅ nlohmann/json.hpp already present. Skipping..."
fi

# === Build Sigilus module ===
echo "🧠 Building Sigilus VM WASM module..."
"$EMXX" \
  -O3 \
  -std=c++17 \
  sigilus_vm.cpp \
  -I include \
  -I "$MBEDTLS_DIR/include" \
  "$STATIC_LIB" \
  -s WASM=1 \
  -s MODULARIZE=1 \
  -s EXPORT_NAME="'SigilusModule'" \
  -s EXPORTED_FUNCTIONS="['_main']" \
  --bind \
  -o sigilus_vm.js

echo "💖 Build complete, master~ Output:"
echo " - sigilus_vm.js"
echo " - sigilus_vm.wasm"
