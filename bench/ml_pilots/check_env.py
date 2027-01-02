#!/usr/bin/env python3
"""Phase 40.5 Step 40.5-0: Hardware, PyTorch CUDA sm_61, llama-server & Gfork Verifier Sanity Receipt."""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request

os.environ.setdefault("OMP_NUM_THREADS", "4")
os.environ.setdefault("MKL_NUM_THREADS", "4")


def check_torch():
    import torch
    info = {
        "torch_version": torch.__version__,
        "cuda_available": torch.cuda.is_available(),
        "cuda_version": torch.version.cuda,
        "device_name": None,
        "free_vram_mb": None,
        "total_vram_mb": None,
        "sm61_matmul_ok": False,
        "sm61_matmul_ms": None,
    }
    if torch.cuda.is_available():
        props = torch.cuda.get_device_properties(0)
        free_b, total_b = torch.cuda.mem_get_info(0)
        info["device_name"] = props.name
        info["compute_cap"] = f"sm_{props.major}{props.minor}"
        info["free_vram_mb"] = round(free_b / (1024 * 1024), 1)
        info["total_vram_mb"] = round(total_b / (1024 * 1024), 1)
        try:
            a = torch.randn((512, 512), device="cuda", dtype=torch.float32)
            b = torch.randn((512, 512), device="cuda", dtype=torch.float32)
            torch.cuda.synchronize()
            t0 = time.perf_counter()
            c = a @ b
            torch.cuda.synchronize()
            dt = (time.perf_counter() - t0) * 1000.0
            assert torch.isfinite(c).all().item()
            info["sm61_matmul_ok"] = True
            info["sm61_matmul_ms"] = round(dt, 3)
        except Exception as e:
            info["sm61_matmul_err"] = str(e)
    return info


def check_packages():
    pkgs = [
        "numpy", "scipy", "cma", "transformers", "accelerate",
        "peft", "trl", "datasets", "huggingface_hub",
        "sentence_transformers", "setfit", "sklearn",
    ]
    out = {}
    for name in pkgs:
        try:
            mod = __import__(name)
            out[name] = getattr(mod, "__version__", "ok")
        except Exception as e:
            out[name] = f"MISSING: {e}"
    return out


def check_llama_server():
    ml_root = os.environ.get("GFORK_ML_DIR", "/mnt/e/Dev/goose/.work/ml")
    llama_bin = os.path.join(ml_root, "tools", "llama-server")
    gguf_135 = os.path.join(ml_root, "models", "gguf", "SmolLM2-135M-Instruct-Q8_0.gguf")
    if not (os.path.isfile(llama_bin) and os.path.isfile(gguf_135)):
        return {"ok": False, "reason": "llama-server or SmolLM2-135M GGUF missing"}

    port = 18941
    proc = subprocess.Popen(
        [
            llama_bin,
            "-m", gguf_135,
            "--host", "127.0.0.1",
            "--port", str(port),
            "-t", "4",
            "-c", "1024",
            "--no-webui",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        ready = False
        for _ in range(60):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1.0) as r:
                    if r.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.25)
        if not ready:
            return {"ok": False, "reason": "llama-server health timeout"}

        payload = {
            "messages": [
                {"role": "system", "content": "Reply with JSON matching the schema."},
                {"role": "user", "content": "Is 7 prime?"},
            ],
            "temperature": 0.0,
            "max_tokens": 32,
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "bool_decision",
                    "strict": True,
                    "schema": {
                        "type": "object",
                        "properties": {"answer": {"type": "boolean"}},
                        "required": ["answer"],
                        "additionalProperties": False,
                    },
                },
            },
        }
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/v1/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        t0 = time.perf_counter()
        with urllib.request.urlopen(req, timeout=15.0) as r:
            resp = json.loads(r.read().decode("utf-8"))
        wall_ms = (time.perf_counter() - t0) * 1000.0
        content = resp["choices"][0]["message"]["content"]
        parsed = json.loads(content)
        timings = resp.get("timings", {})
        return {
            "ok": isinstance(parsed.get("answer"), bool),
            "wall_ms": round(wall_ms, 2),
            "prompt_ms": round(timings.get("prompt_ms", 0.0), 2),
            "predicted_per_second": round(timings.get("predicted_per_second", 0.0), 1),
            "sample_output": content,
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


def check_gfork_verifier():
    gbin = os.environ.get("GOOSE_BIN", "/home/dadhi/goose_wsl_mod/goose")
    env = os.environ.copy()
    env["GOOSE_HOME"] = os.environ.get("GOOSE_HOME", "/home/dadhi/.cache/gfork_home_wsl")
    ver = subprocess.run([gbin, "--version"], capture_output=True, text=True, env=env)
    with tempfile.NamedTemporaryFile("w", suffix=".goose", delete=False) as tf:
        tf.write(
            "pure fn add_one(x: i64) -> i64\n"
            "    requires x >= 0 && x < 1000\n"
            "    ensures result == x + 1\n"
            "{\n"
            "    return x + 1;\n"
            "}\n"
            "fn main() { let _ = add_one(5); }\n"
        )
        tpath = tf.name
    try:
        # Warmup CAS, then measure warm `goose check --verdict=full` & `query unslop`
        subprocess.run([gbin, "check", tpath, "--verdict=full", "--format=json"],
                       capture_output=True, text=True, env=env)
        t0 = time.perf_counter()
        r_ver = subprocess.run([gbin, "check", tpath, "--verdict=full", "--format=json"],
                               capture_output=True, text=True, env=env)
        ver_ms = (time.perf_counter() - t0) * 1000.0
        t1 = time.perf_counter()
        r_uns = subprocess.run([gbin, "query", "unslop", "--fail-on-proven", tpath],
                               capture_output=True, text=True, env=env)
        uns_ms = (time.perf_counter() - t1) * 1000.0
        return {
            "goose_bin": gbin,
            "version": (ver.stdout or ver.stderr).strip().splitlines()[0] if (ver.stdout or ver.stderr) else "ok",
            "verdict_rc": r_ver.returncode,
            "verdict_warm_ms": round(ver_ms, 2),
            "unslop_rc": r_uns.returncode,
            "unslop_ms": round(uns_ms, 2),
        }
    finally:
        os.unlink(tpath)


def main():
    receipt = {
        "omp_num_threads": os.environ.get("OMP_NUM_THREADS"),
        "mkl_num_threads": os.environ.get("MKL_NUM_THREADS"),
        "torch": check_torch(),
        "packages": check_packages(),
        "llama_server_135m": check_llama_server(),
        "gfork_verifier": check_gfork_verifier(),
    }
    print(json.dumps(receipt, indent=2))
    assert receipt["torch"]["sm61_matmul_ok"] or not receipt["torch"]["cuda_available"], "CUDA sm_61 matmul failed!"
    assert receipt["llama_server_135m"]["ok"], f"llama-server failed: {receipt['llama_server_135m']}"
    assert receipt["gfork_verifier"]["verdict_rc"] == 0, "Gfork verdict failed!"
    assert receipt["gfork_verifier"]["unslop_rc"] == 0, "Gfork unslop failed!"
    print("CHECK_ENV: PASS")


if __name__ == "__main__":
    main()
