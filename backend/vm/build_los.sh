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


# === Build Sigilus module ===
echo "🧠 Building Sigilus VM WASM module..."
"$EMXX" \
  los.cpp \
  -I include \
  -I "$MBEDTLS_DIR/include" \
  "$STATIC_LIB" \
  -o los.js \
  -s MODULARIZE=1 \
  -s EXPORT_NAME="createLoomModule" \
  -s EXPORTED_RUNTIME_METHODS=['cwrap'] \
  -s ALLOW_MEMORY_GROWTH=1 \
  -s WASM=1 \
  -lembind \
  --bind \
  -O3

echo "💖 Build complete, master~ Output:"
echo " - los.js"
echo " - los.wasm"
