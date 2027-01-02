#!/usr/bin/env bash
# Phase 40.5 Step 40.5-0: Isolated Self-Install of ML Venv (PyTorch cu118 for Pascal sm_61),
# llama-server (AVX2 + JSON-schema DFA), & Open Weights — ALL caches/models/builds under
# GFORK_ML_DIR (/mnt/e/Dev/goose/.work/ml) so C: stays untouched and 0 bytes are tracked in git!
set -euo pipefail

export PATH="$HOME/.local/bin:$HOME/.cargo/bin:/home/dadhi/tools:$PATH"
export OMP_NUM_THREADS=4
export MKL_NUM_THREADS=4

ML_ROOT="${GFORK_ML_DIR:-/mnt/e/Dev/goose/.work/ml}"
VENV_DIR="$HOME/.gfork_ml_venv"
TOOLS_DIR="$ML_ROOT/tools"
MODELS_DIR="$ML_ROOT/models"
export UV_CACHE_DIR="$ML_ROOT/uv_cache"
export HF_HOME="$ML_ROOT/hf_cache"
export TMPDIR="$ML_ROOT/tmp"
mkdir -p "$TOOLS_DIR" "$MODELS_DIR" "$UV_CACHE_DIR" "$HF_HOME" "$TMPDIR"

echo "=== [1/4] Checking uv & Python 3.12 isolated venv ($VENV_DIR) ==="
if ! command -v uv >/dev/null 2>&1; then
    curl -LsSf https://astral.sh/uv/install.sh | sh
    export PATH="$HOME/.local/bin:$PATH"
fi
uv --version

if [ ! -x "$VENV_DIR/bin/python" ]; then
    uv venv --python 3.12 "$VENV_DIR"
fi
"$VENV_DIR/bin/python" --version

echo "=== [2/4] Installing PyTorch 2.5.1+cu118 (Pascal sm_61 / driver 528.79) + ML stack (single pass!) ==="
# Pin torch==2.5.1+cu118 in the SAME install command so uv never overwrites it with cu12/cu13!
uv pip install --python "$VENV_DIR/bin/python" \
    --extra-index-url https://download.pytorch.org/whl/cu118 \
    --index-strategy unsafe-best-match \
    "torch==2.5.1+cu118" \
    "numpy<2.3" scipy cma "transformers<4.50" accelerate "peft<0.15" "trl<0.15" \
    "datasets<4" huggingface_hub "sentence-transformers<4" "setfit<1.2" \
    scikit-learn requests

echo "=== [3/4] Installing local llama-server (AVX2 native + JSON-schema/GBNF grammar) ==="
LLAMA_BIN="$TOOLS_DIR/llama-server"
if [ ! -x "$LLAMA_BIN" ]; then
    LLAMA_SRC="$TOOLS_DIR/llama.cpp"
    if [ ! -d "$LLAMA_SRC/.git" ]; then
        git clone --depth 1 https://github.com/ggml-org/llama.cpp.git "$LLAMA_SRC"
    fi
    rm -rf "$LLAMA_SRC/build"
    cmake -S "$LLAMA_SRC" -B "$LLAMA_SRC/build" -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_C_COMPILER=clang \
        -DCMAKE_CXX_COMPILER=clang++ \
        -DGGML_CCACHE=OFF \
        -DBUILD_SHARED_LIBS=OFF \
        -DLLAMA_CURL=OFF \
        -DGGML_NATIVE=ON \
        -DGGML_CUDA=OFF
    cmake --build "$LLAMA_SRC/build" --target llama-server -j 6
    cp "$LLAMA_SRC/build/bin/llama-server" "$LLAMA_BIN"
    chmod +x "$LLAMA_BIN"
fi
"$LLAMA_BIN" --version 2>&1 | head -n 3 || true

echo "=== [4/4] Caching open weights under $MODELS_DIR (strictly outside git!) ==="
"$VENV_DIR/bin/python" - <<'PYEOF'
import os
from huggingface_hub import snapshot_download, hf_hub_download

models_dir = os.path.join(os.environ.get("GFORK_ML_DIR", "/mnt/e/Dev/goose/.work/ml"), "models")
hf_repos = [
    ("HuggingFaceTB/SmolLM2-135M-Instruct", os.path.join(models_dir, "SmolLM2-135M-Instruct")),
    ("HuggingFaceTB/SmolLM2-360M-Instruct", os.path.join(models_dir, "SmolLM2-360M-Instruct")),
    ("BAAI/bge-small-en-v1.5",              os.path.join(models_dir, "bge-small-en-v1.5")),
]
for repo, dst in hf_repos:
    if not os.path.exists(os.path.join(dst, "config.json")):
        print(f"Downloading {repo} -> {dst} ...")
        snapshot_download(
            repo_id=repo,
            local_dir=dst,
            ignore_patterns=["*.onnx", "*.onnx_data", "*.msgpack", "*.h5", "*.ot", "onnx/*"],
        )
    else:
        print(f"Cached: {dst}")

gguf_files = [
    ("bartowski/SmolLM2-135M-Instruct-GGUF", "SmolLM2-135M-Instruct-Q8_0.gguf"),
    ("bartowski/SmolLM2-360M-Instruct-GGUF", "SmolLM2-360M-Instruct-Q4_K_M.gguf"),
]
gguf_dir = os.path.join(models_dir, "gguf")
os.makedirs(gguf_dir, exist_ok=True)
for repo, fname in gguf_files:
    dst = os.path.join(gguf_dir, fname)
    if not os.path.exists(dst):
        print(f"Downloading {repo}/{fname} -> {dst} ...")
        hf_hub_download(repo_id=repo, filename=fname, local_dir=gguf_dir)
    else:
        print(f"Cached: {dst}")
PYEOF

echo "=== Step 40.5-0 setup_env.sh COMPLETE ==="
