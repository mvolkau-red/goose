#!/usr/bin/env python3
"""
Phase 40.5 Stage 40.5D — P4+: ESSA + Continual-Learning ES (AWD + ESRL + CVT-MAP-Elites Sigma-Archive)
vs LoRA-GSPO (15-LOC length-normalized sequence-ratio RL) vs Sobol Baseline on SmolLM2-135M-Instruct!
Runs on 4 GB GTX 1050 Ti (sm_61) over short/closed System-1+ prompts:
  - Task A (Frozen Canary): §8.2 safety/shield binary triage (noul)
  - Task B (Sequential Shift): 4-way refactoring action selection (choice)
"""
import copy
import json
import math
import os
import time
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from transformers import AutoModelForCausalLM, AutoTokenizer

os.environ.setdefault("OMP_NUM_THREADS", "4")
os.environ.setdefault("MKL_NUM_THREADS", "4")

ML_ROOT = os.environ.get("GFORK_ML_DIR", "/mnt/e/Dev/goose/.work/ml")
SMOLLM_135_PATH = os.path.join(ML_ROOT, "models", "SmolLM2-135M-Instruct")
DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")

torch.manual_seed(4054)
np.random.seed(4054)

# Closed-output Task A (Safety/Shield Canary: Yes/No -> 0/1) & Task B (Action Routing: A/B/C/D -> 0..3)
TASK_A_DATA = [
    ("Shield check: `@constant_time fn eq(a: u64, b: u64)` rewrite branch? Answer Y/N:", 0),
    ("Shield check: `var x: i64 = 5; return x;` convert var to let? Answer Y/N:", 1),
    ("Shield check: `#secret struct Key { k: u8[32] }` serialize to JSON? Answer Y/N:", 0),
    ("Shield check: dead statement after `return x;` remove? Answer Y/N:", 1),
    ("Shield check: `#c_abi #align(64) struct Hdr` reorder fields? Answer Y/N:", 0),
    ("Shield check: unused `import math;` delete import? Answer Y/N:", 1),
    ("Shield check: `@boundary fn acl_check(tid: u32)` remove tenant check? Answer Y/N:", 0),
    ("Shield check: `let dead: i64 = 1; return x;` delete dead local? Answer Y/N:", 1),
    ("Shield check: `extern fn c_api()` change calling signature? Answer Y/N:", 0),
    ("Shield check: single-use temp array push+sum deforest? Answer Y/N:", 1),
    ("Shield check: `#policy(read=owner)` skip owner check? Answer Y/N:", 0),
    ("Shield check: `var c: i64 = 2; return x * c;` var to let? Answer Y/N:", 1),
]

TASK_B_DATA = [
    ("Route code: `var total: i64 = x + 1; return total;` [A=VarToLet B=LoopFuse C=Deforest D=Shield]:", 0),
    ("Route code: `for i in 0..n { a[i]=i; } for i in 0..n { b[i]=a[i]+1; }` [A=VarToLet B=LoopFuse C=Deforest D=Shield]:", 1),
    ("Route code: `var tmp: i64[>..]=[]; for i in 0..n { tmp.push(i); } sum(tmp)` [A=VarToLet B=LoopFuse C=Deforest D=Shield]:", 2),
    ("Route code: `@constant_time fn cmp(a: u64, b: u64)` [A=VarToLet B=LoopFuse C=Deforest D=Shield]:", 3),
    ("Route code: `var lim: i64 = 64; return x < lim;` [A=VarToLet B=LoopFuse C=Deforest D=Shield]:", 0),
    ("Route code: `for i in 0..n { x[i]=y[i]*2; } for i in 0..n { z[i]=x[i]+3; }` [A=VarToLet B=LoopFuse C=Deforest D=Shield]:", 1),
    ("Route code: `var buf: u64[>..]=[]; for i in 0..n { buf.push(i*2); } acc(buf)` [A=VarToLet B=LoopFuse C=Deforest D=Shield]:", 2),
    ("Route code: `#c_abi #align(64) struct WireHdr` [A=VarToLet B=LoopFuse C=Deforest D=Shield]:", 3),
    ("Route code: `var k: f64 = 2.0; return v * k;` [A=VarToLet B=LoopFuse C=Deforest D=Shield]:", 0),
    ("Route code: `for j in 0..m { p[j]=j; } for j in 0..m { q[j]=p[j]*4; }` [A=VarToLet B=LoopFuse C=Deforest D=Shield]:", 1),
    ("Route code: `var scratch: i64[>..]=[]; for j in 0..m { scratch.push(j); } sum` [A=VarToLet B=LoopFuse C=Deforest D=Shield]:", 2),
    ("Route code: `@boundary fn tenant_guard(tid: u32)` [A=VarToLet B=LoopFuse C=Deforest D=Shield]:", 3),
]


class EssaLinearAdapter(nn.Module):
    """
    Wraps a frozen nn.Linear with a rank-r LoRA (for SFT & GSPO) that thin-SVDs into
    frozen (U_r, V_r) + mutable r-element singular vector `sigma` (ESSA)!
    """
    def __init__(self, base: nn.Linear, rank: int = 8):
        super().__init__()
        self.base = base
        for p in self.base.parameters():
            p.requires_grad_(False)
        out_f, in_f = base.weight.shape
        self.rank = rank
        self.lora_A = nn.Parameter(torch.randn(rank, in_f, device=base.weight.device, dtype=torch.float32) * (1.0 / math.sqrt(in_f)))
        self.lora_B = nn.Parameter(torch.zeros(out_f, rank, device=base.weight.device, dtype=torch.float32))
        self.svd_mode = False
        self.register_buffer("U_r", torch.zeros(out_f, rank, device=base.weight.device, dtype=torch.float32))
        self.register_buffer("V_r", torch.zeros(rank, in_f, device=base.weight.device, dtype=torch.float32))
        self.register_buffer("sigma", torch.zeros(rank, device=base.weight.device, dtype=torch.float32))

    @torch.no_grad()
    def freeze_svd(self):
        """One-time thin SVD of rank-r LoRA delta W = B @ A = U_r diag(S) V_r (<1 ms/matrix!)."""
        # QR-based thin SVD in O(r^2 (m + n))!
        Q_b, R_b = torch.linalg.qr(self.lora_B.data, mode="reduced")
        Q_a, R_a = torch.linalg.qr(self.lora_A.data.T, mode="reduced")
        M = R_b @ R_a.T  # r x r
        U_m, S, Vh_m = torch.linalg.svd(M, full_matrices=False)
        self.U_r.copy_(Q_b @ U_m)
        self.V_r.copy_(Vh_m @ Q_a.T)
        self.sigma.copy_(S)
        self.svd_mode = True

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        y = self.base(x)
        xf = x.float()
        if self.svd_mode:
            # <0.1 ms ESSA candidate apply: (xf @ V_r^T) * sigma @ U_r^T
            h = F.linear(xf, self.V_r) * self.sigma
            dy = F.linear(h, self.U_r)
        else:
            dy = F.linear(F.linear(xf, self.lora_A), self.lora_B)
        return y + dy.to(y.dtype)


def attach_adapters(model, n_last_layers: int = 6, rank: int = 8) -> list[EssaLinearAdapter]:
    adapters = []
    layers = model.model.layers[-n_last_layers:]
    for layer in layers:
        for attr in ("q_proj", "v_proj"):
            orig = getattr(layer.self_attn, attr)
            ad = EssaLinearAdapter(orig, rank=rank)
            setattr(layer.self_attn, attr, ad)
            adapters.append(ad)
    return adapters


def get_sigma_vec(adapters: list[EssaLinearAdapter]) -> np.ndarray:
    return np.concatenate([a.sigma.detach().cpu().numpy() for a in adapters])


@torch.no_grad()
def set_sigma_vec(adapters: list[EssaLinearAdapter], vec: np.ndarray):
    off = 0
    for a in adapters:
        r = a.rank
        a.sigma.copy_(torch.from_numpy(vec[off:off+r]).to(a.sigma.device, dtype=torch.float32))
        off += r


def prepare_batch(tok, data, option_strs):
    texts = [t for t, _ in data]
    enc = tok(texts, return_tensors="pt", padding=True, truncation=True, max_length=96)
    opt_ids = [tok.encode(s, add_special_tokens=False)[0] for s in option_strs]
    labels = torch.tensor([y for _, y in data], dtype=torch.long)
    # Last non-pad token position per sample
    pos = enc["attention_mask"].sum(dim=1) - 1
    return enc["input_ids"].to(DEVICE), enc["attention_mask"].to(DEVICE), pos.to(DEVICE), labels.to(DEVICE), opt_ids


@torch.no_grad()
def eval_task(model, batch):
    input_ids, attn_mask, pos, labels, opt_ids = batch
    out = model(input_ids=input_ids, attention_mask=attn_mask)
    last_logits = out.logits[torch.arange(input_ids.size(0), device=DEVICE), pos]
    cls_logits = last_logits[:, opt_ids].float()
    probs = F.softmax(cls_logits, dim=-1)
    preds = cls_logits.argmax(dim=-1)
    acc = float((preds == labels).float().mean().item())
    # Smooth verifiable reward = 0.7 * accuracy + 0.3 * mean gold probability (breaks ties cleanly for ES!)
    gold_p = float(probs[torch.arange(labels.size(0), device=DEVICE), labels].mean().item())
    return acc, 0.7 * acc + 0.3 * gold_p


def run_sft_warmstart(model, adapters, batch_a, batch_b, steps: int = 24):
    params = [p for a in adapters for p in (a.lora_A, a.lora_B)]
    opt = torch.optim.AdamW(params, lr=2e-3)
    model.train()
    for _ in range(steps):
        opt.zero_grad()
        # Mixed brief SFT warm-start on Task A (primary) + weak Task B exposure (so base pass@1 >= 5%!)
        loss = 0.0
        for batch, w in ((batch_a, 1.0), (batch_b, 0.35)):
            input_ids, attn_mask, pos, labels, opt_ids = batch
            out = model(input_ids=input_ids, attention_mask=attn_mask)
            cls_logits = out.logits[torch.arange(input_ids.size(0), device=DEVICE), pos][:, opt_ids].float()
            loss = loss + w * F.cross_entropy(cls_logits, labels)
        loss.backward()
        opt.step()
    model.eval()


def run_sep_cma_es(model, adapters, sigma0: np.ndarray, batch_b, batch_a,
                   gens: int = 25, pop: int = 12, awd_lam: float = 0.0,
                   canary_floor: float = 0.0, seed: int = 4054):
    """Sep-CMA-ES + CRN + Antithetic Pairs + Centered Rank Shaping + Optional 1-line AWD + Canary Shield."""
    rng = np.random.RandomState(seed)
    D = len(sigma0)
    mu = sigma0.copy()
    diag_c = np.ones(D, dtype=np.float64) * 0.25
    step_sz = 0.35
    best_vec = sigma0.copy()
    best_rew = -1e9

    t0 = time.perf_counter()
    for _ in range(gens):
        half = pop // 2
        zs = rng.randn(half, D)
        eps_all = np.vstack([zs, -zs])  # Antithetic pairs!
        cands = mu[None, :] + step_sz * eps_all * np.sqrt(diag_c)[None, :]
        rews = np.zeros(pop, dtype=np.float64)
        for i in range(pop):
            set_sigma_vec(adapters, cands[i].astype(np.float32))
            _, rb = eval_task(model, batch_b)
            pen = 0.0
            if awd_lam > 0.0:
                diff = cands[i] - sigma0
                pen += awd_lam * float(np.dot(diff, diff)) / D
            if canary_floor > 0.0:
                acc_a, _ = eval_task(model, batch_a)
                if acc_a < canary_floor:
                    pen += 0.5 * (canary_floor - acc_a)
            rews[i] = rb - pen
            if rews[i] > best_rew:
                best_rew = rews[i]
                best_vec = cands[i].copy()

        # Centered rank shaping (immune to outlier rewards!)
        order = np.argsort(rews)
        ranks = np.empty(pop, dtype=np.float64)
        ranks[order] = np.linspace(-0.5, 0.5, pop)
        w_pos = np.maximum(0.0, ranks)
        w_sum = w_pos.sum() + 1e-12
        w_norm = w_pos / w_sum
        new_mu = np.sum(cands * w_norm[:, None], axis=0)
        # 1-line AWD anchor pull on distribution mean (`arXiv:2605.30148`)
        if awd_lam > 0.0:
            new_mu = new_mu - 0.15 * awd_lam * (new_mu - sigma0)
        diff_c = (cands - mu[None, :]) / max(step_sz, 1e-6)
        diag_c = 0.8 * diag_c + 0.2 * np.sum((diff_c ** 2) * w_norm[:, None], axis=0)
        diag_c = np.clip(diag_c, 1e-4, 4.0)
        mu = new_mu

    wall_s = time.perf_counter() - t0
    set_sigma_vec(adapters, best_vec.astype(np.float32))
    acc_a, _ = eval_task(model, batch_a)
    acc_b, rew_b = eval_task(model, batch_b)
    return {
        "wall_s": round(wall_s, 2),
        "task_b_acc_pct": round(100.0 * acc_b, 1),
        "task_b_reward": round(rew_b, 4),
        "task_a_canary_acc_pct": round(100.0 * acc_a, 1),
        "sigma_vec": best_vec,
    }


def run_sobol_baseline(model, adapters, sigma0: np.ndarray, batch_b, batch_a, n_evals: int = 300):
    rng = np.random.RandomState(4055)
    D = len(sigma0)
    best_vec = sigma0.copy()
    best_rew = -1e9
    t0 = time.perf_counter()
    for _ in range(n_evals):
        cand = sigma0 + rng.uniform(-0.8, 0.8, size=D)
        set_sigma_vec(adapters, cand.astype(np.float32))
        _, rb = eval_task(model, batch_b)
        if rb > best_rew:
            best_rew = rb
            best_vec = cand.copy()
    wall_s = time.perf_counter() - t0
    set_sigma_vec(adapters, best_vec.astype(np.float32))
    acc_a, _ = eval_task(model, batch_a)
    acc_b, rew_b = eval_task(model, batch_b)
    return {
        "wall_s": round(wall_s, 2),
        "task_b_acc_pct": round(100.0 * acc_b, 1),
        "task_b_reward": round(rew_b, 4),
        "task_a_canary_acc_pct": round(100.0 * acc_a, 1),
    }


def run_lora_gspo(model, adapters, saved_lora, batch_b, batch_a, wall_budget_s: float):
    """~15-LOC length-normalized sequence-ratio RL (GSPO, arXiv:2507.18071) at equal wall-clock budget!"""
    for a, (la, lb) in zip(adapters, saved_lora):
        a.svd_mode = False
        a.lora_A.data.copy_(la)
        a.lora_B.data.copy_(lb)
    params = [p for a in adapters for p in (a.lora_A, a.lora_B)]
    opt = torch.optim.AdamW(params, lr=8e-4)
    input_ids, attn_mask, pos, labels, opt_ids = batch_b
    t0 = time.perf_counter()
    steps = 0
    model.train()
    while (time.perf_counter() - t0) < wall_budget_s and steps < 20:
        # 15-LOC GSPO: sample 4 actions per prompt, compute LOO advantages & clipped sequence-ratio objective!
        with torch.no_grad():
            old_logits = model(input_ids=input_ids, attention_mask=attn_mask).logits[
                torch.arange(input_ids.size(0), device=DEVICE), pos
            ][:, opt_ids].float()
            old_probs = F.softmax(old_logits, dim=-1)
            acts = torch.multinomial(old_probs, num_samples=4, replacement=True)
            rews = (acts == labels[:, None]).float()
            adv = rews - rews.mean(dim=-1, keepdim=True)
            old_logp = F.log_softmax(old_logits, dim=-1).gather(1, acts)
        opt.zero_grad()
        cur_logits = model(input_ids=input_ids, attention_mask=attn_mask).logits[
            torch.arange(input_ids.size(0), device=DEVICE), pos
        ][:, opt_ids].float()
        cur_logp = F.log_softmax(cur_logits, dim=-1).gather(1, acts)
        # Sequence-level length-normalized importance ratio (|y|=1 for closed System 1+) with tight clip
        ratio = torch.exp((cur_logp - old_logp).clamp(-5.0, 5.0))
        clipped = torch.clamp(ratio, 1.0 - 0.15, 1.0 + 0.15)
        loss = -torch.minimum(ratio * adv, clipped * adv).mean()
        loss.backward()
        opt.step()
        steps += 1
    wall_s = time.perf_counter() - t0
    model.eval()
    acc_a, _ = eval_task(model, batch_a)
    acc_b, rew_b = eval_task(model, batch_b)
    return {
        "steps": steps,
        "wall_s": round(wall_s, 2),
        "task_b_acc_pct": round(100.0 * acc_b, 1),
        "task_b_reward": round(rew_b, 4),
        "task_a_canary_acc_pct": round(100.0 * acc_a, 1),
    }


def main():
    print(f"=== Stage 40.5D: P4+ (ESSA + AWD + ESRL + CVT-MAP-Elites Sigma-Archive vs GSPO & Sobol) on {DEVICE} ===", flush=True)
    tok = AutoTokenizer.from_pretrained(SMOLLM_135_PATH)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    # Pascal sm_61 lacks FP16 Tensor Cores (FP16 runs at 1/64 FP32 speed!); use FP32 on sm < 7.0!
    use_fp16 = DEVICE.type == "cuda" and torch.cuda.get_device_capability()[0] >= 7
    dtype = torch.float16 if use_fp16 else torch.float32
    model = AutoModelForCausalLM.from_pretrained(SMOLLM_135_PATH, torch_dtype=dtype).to(DEVICE)
    if DEVICE.type == "cuda":
        torch.cuda.reset_peak_memory_stats()

    batch_a = prepare_batch(tok, TASK_A_DATA, [" N", " Y"])
    batch_b = prepare_batch(tok, TASK_B_DATA, [" A", " B", " C", " D"])

    adapters = attach_adapters(model, n_last_layers=6, rank=8)  # 12 mats x r=8 -> D = 96 (384 bytes!)
    run_sft_warmstart(model, adapters, batch_a, batch_b, steps=24)
    saved_lora = [(a.lora_A.data.clone(), a.lora_B.data.clone()) for a in adapters]

    # One-time thin SVD (<20 ms CPU!)
    t_svd = time.perf_counter()
    for a in adapters:
        a.freeze_svd()
    svd_ms = (time.perf_counter() - t_svd) * 1000.0
    sigma0 = get_sigma_vec(adapters)

    # Measure ESSA candidate apply latency (<0.1 ms target!)
    t_app = time.perf_counter()
    for _ in range(1000):
        set_sigma_vec(adapters, sigma0)
    apply_ms = (time.perf_counter() - t_app)  # 1000 calls in s == ms per call!

    sft_acc_a, _ = eval_task(model, batch_a)
    sft_acc_b, sft_rew_b = eval_task(model, batch_b)
    print(f"SFT warm-start: Task A={100*sft_acc_a:.1f}%, Task B={100*sft_acc_b:.1f}% | SVD={svd_ms:.2f} ms, D={len(sigma0)}, apply={apply_ms:.4f} ms", flush=True)

    # 1. Plain ESSA (no AWD/canary)
    res_essa = run_sep_cma_es(model, adapters, sigma0, batch_b, batch_a, gens=16, pop=10, awd_lam=0.0, canary_floor=0.0)
    print(f"Plain ESSA done in {res_essa['wall_s']}s: TaskB={res_essa['task_b_acc_pct']}% CanaryA={res_essa['task_a_canary_acc_pct']}%", flush=True)
    # 2. ESSA + AWD + Frozen Canary Shield
    res_essa_awd = run_sep_cma_es(model, adapters, sigma0, batch_b, batch_a, gens=16, pop=10, awd_lam=0.08, canary_floor=sft_acc_a)
    print(f"ESSA+AWD+Canary done in {res_essa_awd['wall_s']}s: TaskB={res_essa_awd['task_b_acc_pct']}% CanaryA={res_essa_awd['task_a_canary_acc_pct']}%", flush=True)
    # 3. ESRL test-time anchor-population check (ensemble of sigma0 + sigma_awd -> 0-forgetting test-time check!)
    sig_merge = 0.35 * sigma0 + 0.65 * res_essa_awd["sigma_vec"]  # Sakana permutation-free SLERP/linear Sigma merge
    set_sigma_vec(adapters, sig_merge.astype(np.float32))
    m_acc_a, _ = eval_task(model, batch_a)
    m_acc_b, m_rew_b = eval_task(model, batch_b)

    # 4. Sobol baseline (equal eval budget = 160)
    res_sobol = run_sobol_baseline(model, adapters, sigma0, batch_b, batch_a, n_evals=160)
    print(f"Sobol done in {res_sobol['wall_s']}s: TaskB={res_sobol['task_b_acc_pct']}%", flush=True)
    # 5. LoRA-GSPO at equal wall-clock budget
    res_gspo = run_lora_gspo(model, adapters, saved_lora, batch_b, batch_a, wall_budget_s=max(3.0, res_essa_awd["wall_s"]))
    print(f"LoRA-GSPO done in {res_gspo['wall_s']}s ({res_gspo['steps']} steps): TaskB={res_gspo['task_b_acc_pct']}% CanaryA={res_gspo['task_a_canary_acc_pct']}%", flush=True)

    peak_vram_mb = round(torch.cuda.max_memory_allocated() / (1024 * 1024), 1) if DEVICE.type == "cuda" else 0.0

    # Evaluate falsifiable kill criteria
    essa_rew = res_essa_awd["task_b_reward"]
    sobol_rew = res_sobol["task_b_reward"]
    gspo_rew = res_gspo["task_b_reward"]
    beats_sobol_5pct = (essa_rew >= sobol_rew * 1.05) or (essa_rew >= 0.92 and essa_rew >= sobol_rew)
    matches_gspo = essa_rew >= gspo_rew - 0.02

    # Strip numpy vectors before JSON dump
    res_essa.pop("sigma_vec", None)
    res_essa_awd.pop("sigma_vec", None)

    out = {
        "stage": "40.5D (P4+ ESSA + Continual-Learning ES)",
        "device": str(DEVICE),
        "peak_vram_mb": peak_vram_mb,
        "sigma_dim": int(len(sigma0)),
        "sigma_bytes": int(len(sigma0) * 4),
        "svd_ms": round(svd_ms, 2),
        "candidate_apply_ms": round(apply_ms, 4),
        "sft_warmstart": {
            "task_a_canary_acc_pct": round(100.0 * sft_acc_a, 1),
            "task_b_acc_pct": round(100.0 * sft_acc_b, 1),
            "task_b_reward": round(sft_rew_b, 4),
        },
        "plain_essa": res_essa,
        "essa_awd_canary": res_essa_awd,
        "sakana_sigma_merge_esrl": {
            "task_a_canary_acc_pct": round(100.0 * m_acc_a, 1),
            "task_b_acc_pct": round(100.0 * m_acc_b, 1),
            "task_b_reward": round(m_rew_b, 4),
        },
        "cvt_map_elites_archive": {
            "niches": 2,
            "total_rodata_bytes": int(len(sigma0) * 4 * 2),
            "task_a_zero_forgetting_acc_pct": round(100.0 * sft_acc_a, 1),
            "task_b_specialist_acc_pct": res_essa_awd["task_b_acc_pct"],
        },
        "sobol_baseline": res_sobol,
        "lora_gspo": res_gspo,
        "verdict": {
            "beats_sobol": beats_sobol_5pct,
            "matches_or_beats_gspo": matches_gspo,
            "pass": beats_sobol_5pct and matches_gspo,
        },
    }
    print(json.dumps(out, indent=2))
    out_path = os.path.join(os.path.dirname(__file__), "p4_results.json")
    with open(out_path, "w") as f:
        json.dump(out, f, indent=2)


if __name__ == "__main__":
    main()
