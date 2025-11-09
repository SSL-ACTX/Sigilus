import os
import re
import jsmin
import argparse
import subprocess
import tempfile
import gzip
import brotli
import time

# Files to include in the bundle, in order of dependency
SOURCE_FILES = [
    "js/los.js",
    "js/sigilus_vm.js",
    "js/rune_pattern.js",
    "js/aes_decrypt.js",
    "js/frame_loader.js",
    "js/sigilus_autohook.js",
    "js/sigilus_client.js"
    #"js/phantom_traps.js" # for basic anti-debugging
]

# Files excluded from --silent mode
SILENT_SKIP_FILES = {"los.js", "sigilus_vm.js"}
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
RESERVED_GLOBALS = ["window", "document"]

# Map of filenames to the symbols they export
EXPORT_MAP = {
    "los.js": "createLoomModule",
    "sigilus_vm.js": "SigilusModule",
    "aes_decrypt.js": "loadAndDecryptWasmFrame"
}


def silence_console(code: str) -> str:
    """Replaces console.log(...) with console.log("")."""
    pattern = re.compile(
        r'^\s*(console\.(log|warn|error|info))\s*\(.*?\);\s*$',
        re.MULTILINE
    )
    return pattern.sub(lambda m: f'{m.group(1)}("");', code)


def compress_bundle(path: str):
    """
    Creates gzip and brotli compressed versions of the given file.
    This function should only be called after the source file is completely written.
    """
    print("🌀 Compressing bundle...")
    time.sleep(0.2)
    try:
        with open(path, "rb") as f:
            data = f.read()

        if not data:
            print(f"❌ ERROR: Attempted to compress an empty file: {path}. Aborting compression.")
            return

        # Gzip
        gz_path = path + ".gz"
        with gzip.open(gz_path, "wb") as f_gz:
            f_gz.write(data)
        print(f"🟢 Gzipped: {gz_path} ({len(data)} -> {os.path.getsize(gz_path)} bytes)")

        # Brotli
        br_path = path + ".br"
        with open(br_path, "wb") as f_br:
            f_br.write(brotli.compress(data))
        print(f"🟢 Brotli compressed: {br_path} ({len(data)} -> {os.path.getsize(br_path)} bytes)")

    except FileNotFoundError:
        print(f"❌ ERROR: Could not find bundle file to compress at {path}.")
    except Exception as e:
        print(f"❌ An unexpected error occurred during compression: {e}")


def build_bundle(obs=False, esm=False, silent=False, compress=False):
    """
    Builds the JavaScript bundle by systematically processing and writing the file.
    """
    output_file = "phantom.bundle.min.mjs" if esm else "phantom.bundle.min.js"
    output_path = os.path.join(SCRIPT_DIR, "js", output_file)
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    print(f"📦 Starting build for: {output_path}")

    # Step 1: Aggregate all source code in memory
    print("📄 Reading and concatenating source files...")
    source_code_parts = []
    export_statements = []

    for name in SOURCE_FILES:
        path = os.path.join(SCRIPT_DIR, name)
        if not os.path.exists(path):
            raise FileNotFoundError(f"FATAL: Required source file not found at {path}.")

        with open(path, "r", encoding="utf-8") as f:
            code = f.read()
            filename = os.path.basename(name)

            if silent and filename not in SILENT_SKIP_FILES:
                code = silence_console(code)

            source_code_parts.append(code)

            export_name = EXPORT_MAP.get(filename)
            if export_name:
                if esm:
                    export_statements.append(f"export {{ {export_name} }};")
                else:
                    export_statements.append(f"window.{export_name} = {export_name};")

    concatenated_code = "\n".join(source_code_parts)

    # --- Step 2: Prepare final content with wrappers and exports ---
    if not esm:
        final_bundle_parts = [
            "(function(window,document){'use strict';",
            concatenated_code,
            *export_statements,
            "})(window,document);"
        ]
    else:
        final_bundle_parts = [concatenated_code, *export_statements]

    processed_content = "\n".join(final_bundle_parts)

    # Step 3: Apply minification or obfuscation
    if obs and not esm:
        print("⚠️  Obfuscating full bundle...")
        processed_content = obfuscate_code(processed_content)
    elif not esm:
        print("⚪ Minifying full bundle...")
        processed_content = jsmin.jsmin(processed_content)
    else:
        print("🟢 Skipping minification/obfuscation for ESM output.")

    # Step 4: Write the final, processed bundle to disk
    print(f"✍️  Writing final bundle to {output_path}...")
    with open(output_path, "w", encoding="utf-8") as out:
        out.write(processed_content)

    print(f"✅ Bundle created: {output_path} ({os.path.getsize(output_path)} bytes)")

    # Step 5: Compress the final file AFTER it has been written
    if compress:
        compress_bundle(output_path)


def obfuscate_code(code: str) -> str:
    current_reserved = RESERVED_GLOBALS + list(EXPORT_MAP.values()) + [
        "SigilusClient", "SigilusAutoHook", "SigilusRunePattern"
    ]
    with tempfile.TemporaryDirectory() as temp_dir:
        input_path = os.path.join(temp_dir, "input.js")
        output_path = os.path.join(temp_dir, "output.js")
        with open(input_path, "w", encoding="utf-8") as f:
            f.write(code)

        try:
            command = [
                "npx", "javascript-obfuscator", input_path,
                "--output", output_path,
                "--self-defending",
                "--string-array",
                "--split-strings", "--split-strings-chunk-length", "3",
                "--string-array-encoding", "base64",
                "--string-array-rotate",
                "--string-array-shuffle",
                "--string-array-threshold", "0.30",
                "--string-array-calls-transform",
                "--string-array-calls-transform-threshold", "0.5",
                "--string-array-indexes-type", "hexadecimal-number",
                "--string-array-index-shift",
                "--string-array-wrappers-count", "4",
                "--string-array-wrappers-chained-calls",
                "--string-array-wrappers-type", "variable",
                "--identifier-names-generator", "hexadecimal",
                "--dead-code-injection",
                "--dead-code-injection-threshold", "0.15",
                "--numbers-to-expressions",
                "--transform-object-keys",
                "--disable-console-output",
                "--control-flow-flattening",
                "--control-flow-flattening-threshold", "0.10",
                "--reserved-names", ",".join(current_reserved)
            ]
            subprocess.run(
                command, check=True, capture_output=True, text=True, encoding="utf-8"
            )
        except subprocess.CalledProcessError as e:
            print(f"❌ Obfuscation failed:\n--- STDOUT ---\n{e.stdout}\n--- STDERR ---\n{e.stderr}")
            raise
        except FileNotFoundError:
            print("❌ Obfuscation failed: 'npx' command not found. Is Node.js installed and in your PATH?")
            raise


        with open(output_path, "r", encoding="utf-8") as f:
            return f.read()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Build the Sigilus JS bundle.",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--obs", action="store_true", help="Obfuscate JavaScript bundle (non-ESM only).")
    parser.add_argument("--esm", action="store_true", help="Output ESM-compatible bundle (not minified/obfuscated).")
    parser.add_argument("--silent", action="store_true", help="Silence all console.* calls (excluding VM/ASM files).")
    parser.add_argument("--compress", action="store_true", help="Compress output with gzip and brotli.")
    args = parser.parse_args()

    build_bundle(obs=args.obs, esm=args.esm, silent=args.silent, compress=args.compress)
