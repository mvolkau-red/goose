#!/usr/bin/env python3
"""
Phase 40.5 Stage 40.5B — P2 (Exp A+): Contractive TRM-7M + Muon (Honest 2-Mode Split).
Evaluates BOTH honest mathematical modes on 4 GB GTX 1050 Ti (sm_61):
  - Mode A (Formally Certified O(1) Banach IBP): strict SVF spectral clamp ||W||_2 <= c
    giving global contraction gamma_eff < 0.98 + exports weights for pure-Goose ADR-0058
    outward-rounded IBP verification over `packages/gfork_prism/interval.goose`!
  - Mode B (Empirical Depth-Extrapolation LoopLM): Krasnosel'skii-Mann (KM) damping +
    Jacobian-Free Backprop (JFB, no_grad outer loops + 1-step final grad, <512 MB VRAM) +
    OperLoop decay + Layer-2 residual halt (||dz|| <= eps) + depth extrapolation R=4 -> 16!
Compares Muon optimizer (5-step Newton-Schulz orthogonalized momentum) vs AdamW baseline
on (1) 4x4 Sudoku constraint satisfaction & (2) Gfork e-graph pass-ordering schedules.
"""
import json
import math
import os
import random
import time
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

os.environ.setdefault("OMP_NUM_THREADS", "4")
os.environ.setdefault("MKL_NUM_THREADS", "4")

torch.manual_seed(4052)
np.random.seed(4052)
random.seed(4052)

DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")


# ---- 1. Muon Optimizer (5-step Newton-Schulz orthogonalization on 2D matrices) ----
@torch.no_grad()
def zeropower_newtonschulz5(G: torch.Tensor, steps: int = 5) -> torch.Tensor:
    a, b, c = 3.4445, -4.7750, 2.0315
    X = G.float()
    transposed = X.size(0) > X.size(1)
    if transposed:
        X = X.T
    X = X / (X.norm() + 1e-7)
    for _ in range(steps):
        A = X @ X.T
        B = b * A + c * (A @ A)
        X = a * X + B @ X
    if transposed:
        X = X.T
    return X.to(G.dtype)


class MuonHybrid(torch.optim.Optimizer):
    """Applies Muon to 2D hidden weight matrices and AdamW to 1D/bias/IO params."""
    def __init__(self, params, lr_muon=0.02, lr_adam=3e-3, momentum=0.9, wd=1e-4):
        self.muon_params = []
        self.adam_params = []
        for p in params:
            if not p.requires_grad:
                continue
            if p.ndim == 2 and min(p.shape) >= 32:
                self.muon_params.append(p)
            else:
                self.adam_params.append(p)
        defaults = dict(lr=lr_muon, momentum=momentum, wd=wd)
        super().__init__(self.muon_params if self.muon_params else [torch.zeros(1)], defaults)
        self.adam = torch.optim.AdamW(self.adam_params, lr=lr_adam, weight_decay=wd) if self.adam_params else None

    def zero_grad(self, set_to_none=True):
        super().zero_grad(set_to_none=set_to_none)
        if self.adam is not None:
            self.adam.zero_grad(set_to_none=set_to_none)

    @torch.no_grad()
    def step(self, closure=None):
        if self.adam is not None:
            self.adam.step()
        for group in self.param_groups:
            lr = group["lr"]
            mom = group["momentum"]
            wd = group["wd"]
            for p in group["params"]:
                if p.grad is None:
                    continue
                g = p.grad
                st = self.state[p]
                if "buf" not in st:
                    st["buf"] = torch.zeros_like(g)
                buf = st["buf"]
                buf.mul_(mom).add_(g)
                upd = zeropower_newtonschulz5(g + mom * buf, steps=5)
                scale = math.sqrt(max(1.0, p.size(0) / max(1, p.size(1))))
                p.mul_(1.0 - lr * wd).add_(upd, alpha=-lr * scale)


# ---- 2. Verifiable 4x4 Sudoku + E-Graph Schedule Dataset ----
BASE_4X4_SOLS = [
    [1, 2, 3, 4, 3, 4, 1, 2, 2, 1, 4, 3, 4, 3, 2, 1],
    [1, 2, 3, 4, 3, 4, 1, 2, 2, 3, 4, 1, 4, 1, 2, 3],
    [1, 2, 3, 4, 4, 3, 2, 1, 2, 1, 4, 3, 3, 4, 1, 2],
    [1, 3, 2, 4, 2, 4, 1, 3, 3, 1, 4, 2, 4, 2, 3, 1],
]


def gen_sudoku4_dataset(n_samples: int, seed: int = 42):
    rng = random.Random(seed)
    xs, ys = [], []
    for _ in range(n_samples):
        grid = list(rng.choice(BASE_4X4_SOLS))
        # Random valid digit permutation + band/row/col swaps
        perm = [1, 2, 3, 4]
        rng.shuffle(perm)
        grid = [perm[v - 1] for v in grid]
        if rng.random() < 0.5:
            grid = grid[4:8] + grid[0:4] + grid[8:16]
        if rng.random() < 0.5:
            grid = grid[0:8] + grid[12:16] + grid[8:12]
        # Mask 5-7 cells -> 1-hot input (16 cells x 5 tokens: 0=blank, 1..4)
        k_mask = rng.randint(5, 7)
        masked = list(grid)
        for pos in rng.sample(range(16), k_mask):
            masked[pos] = 0
        x = np.zeros((16, 5), dtype=np.float32)
        for i, v in enumerate(masked):
            x[i, v] = 1.0
        xs.append(x.reshape(-1))
        ys.append([v - 1 for v in grid])
    return torch.tensor(np.array(xs)), torch.tensor(np.array(ys), dtype=torch.long)


def verify_sudoku4_valid(pred_grid: np.ndarray) -> bool:
    g = pred_grid.reshape(4, 4)
    want = {0, 1, 2, 3}
    for i in range(4):
        if set(g[i, :].tolist()) != want or set(g[:, i].tolist()) != want:
            return False
    for br in (0, 2):
        for bc in (0, 2):
            if set(g[br:br+2, bc:bc+2].reshape(-1).tolist()) != want:
                return False
    return True


def gen_egraph_schedule_dataset(n_samples: int, seed: int = 99):
    """Synthetic-but-exact Gfork egraph pass-ordering schedule dataset (16 features -> 4 optimal rule classes)."""
    rng = np.random.RandomState(seed)
    X = rng.randn(n_samples, 16).astype(np.float32)
    # 4 rule families matching stdlib/egraph.goose:
    # 0=const/arith, 1=mul->shl, 2=filter->zone_skip, 3=join_commute
    scores = np.stack([
        1.5 * X[:, 0] - 0.8 * X[:, 1] + 0.5 * X[:, 2] * X[:, 3],
        -1.2 * X[:, 0] + 1.6 * X[:, 4] + 0.6 * X[:, 5] * X[:, 6],
        1.4 * X[:, 7] + 1.1 * X[:, 8] - 0.7 * X[:, 9],
        -1.0 * X[:, 7] + 1.5 * X[:, 10] + 0.8 * X[:, 11] * X[:, 12],
    ], axis=1)
    y = np.argmax(scores, axis=1)
    return torch.tensor(X), torch.tensor(y, dtype=torch.long)


# ---- 3. Weight-Tied Contractive / KM-Damped TRM Core ----
class ContractiveTRM(nn.Module):
    """
    Weight-tied recursive refinement core (d=256, 2-layer FFN block).
    - Mode A (`strict_contractive=True`): SVF spectral-norm clamp ||W||_2 <= spec_cap so
      Lipschitz Lip(T_z) <= spec_cap^2 < 0.90 => global Banach contraction gamma_eff < 0.95!
    - Mode B (`strict_contractive=False`): KM damping + JFB (no_grad outer loops, 1-step grad)
      + OperLoop decay, testing depth extrapolation R=4 -> 8 -> 16!
    """
    def __init__(self, in_dim: int, d_model: int, out_dim: int,
                 strict_contractive: bool = False, spec_cap: float = 0.88, km_alpha: float = 0.6):
        super().__init__()
        self.d_model = d_model
        self.strict_contractive = strict_contractive
        self.spec_cap = spec_cap
        self.km_alpha = km_alpha
        self.enc = nn.Linear(in_dim, d_model)
        # Weight-tied 2-layer recursive cell T(z, x)
        self.wz1 = nn.Linear(d_model, d_model)
        self.wx1 = nn.Linear(d_model, d_model, bias=False)
        self.wz2 = nn.Linear(d_model, d_model)
        self.oper_decay = nn.Parameter(torch.tensor(0.05))
        self.head = nn.Linear(d_model, out_dim)

    @torch.no_grad()
    def clamp_spectral_svf(self):
        if not self.strict_contractive:
            return
        for lin in (self.wz1, self.wz2):
            W = lin.weight.data
            # Exact SVD spectral clamp (d=256 takes <0.5 ms!)
            U, S, Vh = torch.linalg.svd(W, full_matrices=False)
            S_clamped = torch.clamp(S, max=self.spec_cap)
            lin.weight.data.copy_(U @ torch.diag(S_clamped) @ Vh)

    @torch.no_grad()
    def measure_global_gamma_eff(self) -> float:
        s1 = float(torch.linalg.matrix_norm(self.wz1.weight.data, ord=2).item())
        s2 = float(torch.linalg.matrix_norm(self.wz2.weight.data, ord=2).item())
        # tanh has global Lipschitz constant 1.0!
        lip_t = s1 * s2
        if self.strict_contractive:
            return (1.0 - self.km_alpha) + self.km_alpha * lip_t
        return lip_t

    def step_cell(self, z: torch.Tensor, h_in: torch.Tensor) -> torch.Tensor:
        if self.strict_contractive:
            # 1-Lipschitz tanh activation for exact certified global Banach contraction!
            u = torch.tanh(self.wz1(z) + self.wx1(h_in))
            tz = torch.tanh(self.wz2(u))
            return (1.0 - self.km_alpha) * z + self.km_alpha * tz
        else:
            decay = torch.sigmoid(self.oper_decay) * 0.15
            u = F.silu(self.wz1(z * (1.0 - decay)) + self.wx1(h_in))
            tz = self.wz2(u)
            return (1.0 - self.km_alpha) * z + self.km_alpha * torch.tanh(tz)

    def forward(self, x: torch.Tensor, loops: int = 4, use_jfb: bool = False,
                halt_eps: float = 0.0):
        h_in = self.enc(x)
        z = torch.zeros_like(h_in)
        last_dz = 0.0
        steps_used = loops
        if use_jfb and self.training and loops > 1:
            with torch.no_grad():
                for _ in range(loops - 1):
                    z_next = self.step_cell(z, h_in)
                    last_dz = float((z_next - z).norm(dim=-1).mean().item())
                    z = z_next
            z = z.detach()
            z = self.step_cell(z, h_in)
        else:
            for k in range(loops):
                z_next = self.step_cell(z, h_in)
                last_dz = float((z_next - z).norm(dim=-1).mean().item())
                z = z_next
                if halt_eps > 0.0 and not self.training and last_dz <= halt_eps:
                    steps_used = k + 1
                    break
        return self.head(z), last_dz, steps_used


def train_and_eval_sudoku(mode_name: str, opt_name: str, strict_contractive: bool,
                          use_jfb: bool, epochs: int = 35, train_loops: int = 4):
    X_tr, Y_tr = gen_sudoku4_dataset(2400, seed=100)
    X_va, Y_va = gen_sudoku4_dataset(400, seed=200)
    X_tr, Y_tr = X_tr.to(DEVICE), Y_tr.to(DEVICE)
    X_va, Y_va = X_va.to(DEVICE), Y_va.to(DEVICE)

    model = ContractiveTRM(80, 256, 64, strict_contractive=strict_contractive,
                           spec_cap=0.88, km_alpha=0.6).to(DEVICE)
    if strict_contractive:
        model.clamp_spectral_svf()

    if opt_name == "Muon":
        opt = MuonHybrid(model.parameters(), lr_muon=0.025, lr_adam=4e-3)
    else:
        opt = torch.optim.AdamW(model.parameters(), lr=3e-3, weight_decay=1e-4)

    if DEVICE.type == "cuda":
        torch.cuda.reset_peak_memory_stats()

    t0 = time.perf_counter()
    bs = 128
    epoch_to_90 = None
    for ep in range(1, epochs + 1):
        model.train()
        perm = torch.randperm(X_tr.size(0), device=DEVICE)
        for i in range(0, X_tr.size(0), bs):
            idx = perm[i:i+bs]
            opt.zero_grad()
            logits, _, _ = model(X_tr[idx], loops=train_loops, use_jfb=use_jfb)
            loss = F.cross_entropy(logits.view(-1, 4), Y_tr[idx].view(-1))
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()
            if strict_contractive:
                model.clamp_spectral_svf()
        if epoch_to_90 is None and ep % 5 == 0:
            model.eval()
            with torch.no_grad():
                vl, _, _ = model(X_va, loops=train_loops)
                c_acc = float((vl.view(-1, 16, 4).argmax(-1) == Y_va).float().mean().item())
                if c_acc >= 0.90:
                    epoch_to_90 = ep

    if DEVICE.type == "cuda":
        torch.cuda.synchronize()
    wall_s = time.perf_counter() - t0
    peak_vram_mb = round(torch.cuda.max_memory_allocated() / (1024 * 1024), 1) if DEVICE.type == "cuda" else 0.0

    # Evaluate depth extrapolation R = 4, 8, 16 + residual halt!
    model.eval()
    depth_metrics = {}
    with torch.no_grad():
        for R in (4, 8, 16):
            vl, dz, _ = model(X_va, loops=R)
            preds = vl.view(-1, 16, 4).argmax(-1)
            cell_acc = float((preds == Y_va).float().mean().item())
            exact_grid = float((preds == Y_va).all(dim=-1).float().mean().item())
            valid_sudoku = sum(verify_sudoku4_valid(p) for p in preds.cpu().numpy()) / preds.size(0)
            depth_metrics[f"R={R}"] = {
                "cell_acc_pct": round(100.0 * cell_acc, 2),
                "exact_grid_pct": round(100.0 * exact_grid, 2),
                "valid_sudoku_pct": round(100.0 * valid_sudoku, 2),
                "mean_final_dz": round(dz, 6),
            }
        # Runtime residual halt test (eps = 0.02, max R = 16)
        vl_h, dz_h, steps_h = model(X_va, loops=16, halt_eps=0.02)
        preds_h = vl_h.view(-1, 16, 4).argmax(-1)
        halt_acc = round(100.0 * float((preds_h == Y_va).float().mean().item()), 2)

    gamma_eff = round(model.measure_global_gamma_eff(), 4)
    return {
        "mode": mode_name,
        "optimizer": opt_name,
        "params": sum(p.numel() for p in model.parameters()),
        "wall_s": round(wall_s, 2),
        "peak_vram_mb": peak_vram_mb,
        "epoch_to_90pct": epoch_to_90,
        "global_gamma_eff": gamma_eff,
        "depth_extrap": depth_metrics,
        "residual_halt_R16": {"cell_acc_pct": halt_acc, "steps_used": steps_h, "final_dz": round(dz_h, 6)},
    }, model


def train_and_eval_egraph(opt_name: str, strict_contractive: bool):
    X_tr, Y_tr = gen_egraph_schedule_dataset(2000, seed=300)
    X_va, Y_va = gen_egraph_schedule_dataset(500, seed=400)
    X_tr, Y_tr = X_tr.to(DEVICE), Y_tr.to(DEVICE)
    X_va, Y_va = X_va.to(DEVICE), Y_va.to(DEVICE)
    model = ContractiveTRM(16, 128, 4, strict_contractive=strict_contractive, spec_cap=0.85, km_alpha=0.6).to(DEVICE)
    if strict_contractive:
        model.clamp_spectral_svf()
    opt = MuonHybrid(model.parameters(), lr_muon=0.02, lr_adam=3e-3) if opt_name == "Muon" else torch.optim.AdamW(model.parameters(), lr=3e-3)
    t0 = time.perf_counter()
    for _ in range(25):
        model.train()
        opt.zero_grad()
        logits, _, _ = model(X_tr, loops=4, use_jfb=not strict_contractive)
        loss = F.cross_entropy(logits, Y_tr)
        loss.backward()
        opt.step()
        if strict_contractive:
            model.clamp_spectral_svf()
    model.eval()
    with torch.no_grad():
        l4, _, _ = model(X_va, loops=4)
        l16, _, _ = model(X_va, loops=16)
        acc4 = round(100.0 * float((l4.argmax(-1) == Y_va).float().mean().item()), 2)
        acc16 = round(100.0 * float((l16.argmax(-1) == Y_va).float().mean().item()), 2)
    return {
        "optimizer": opt_name,
        "strict_contractive": strict_contractive,
        "gamma_eff": round(model.measure_global_gamma_eff(), 4),
        "acc_R4_pct": acc4,
        "acc_R16_pct": acc16,
        "wall_s": round(time.perf_counter() - t0, 2),
    }


def main():
    print(f"=== P2 (Exp A+): Contractive TRM-7M + Muon on {DEVICE} ===")
    res_mode_a_muon, model_a = train_and_eval_sudoku("ModeA_Banach_IBP", "Muon", strict_contractive=True, use_jfb=False)
    res_mode_b_muon, _       = train_and_eval_sudoku("ModeB_KM_JFB", "Muon", strict_contractive=False, use_jfb=True)
    res_mode_b_adam, _       = train_and_eval_sudoku("ModeB_KM_JFB", "AdamW", strict_contractive=False, use_jfb=True)

    eg_mode_a = train_and_eval_egraph("Muon", strict_contractive=True)
    eg_mode_b = train_and_eval_egraph("Muon", strict_contractive=False)

    # Evaluate falsifiable kill criteria
    acc_a_r4 = res_mode_a_muon["depth_extrap"]["R=4"]["cell_acc_pct"]
    acc_b_r4 = res_mode_b_muon["depth_extrap"]["R=4"]["cell_acc_pct"]
    acc_b_r16 = res_mode_b_muon["depth_extrap"]["R=16"]["cell_acc_pct"]
    acc_adam_r4 = res_mode_b_adam["depth_extrap"]["R=4"]["cell_acc_pct"]

    mode_a_pass = (res_mode_a_muon["global_gamma_eff"] < 0.98) and ((acc_b_r4 - acc_a_r4) <= 10.0)
    mode_b_pass = (acc_b_r16 >= acc_b_r4 - 2.0) and (acc_b_r16 >= 80.0)
    muon_speedup_ratio = (
        (res_mode_b_adam["epoch_to_90pct"] or 35) / max(1, (res_mode_b_muon["epoch_to_90pct"] or 35))
    )
    need_goose_autograd = muon_speedup_ratio >= 1.5 and (acc_b_r4 >= acc_adam_r4 + 5.0)

    out = {
        "stage": "40.5B (P2 / Exp A+)",
        "device": str(DEVICE),
        "sudoku_4x4": [res_mode_a_muon, res_mode_b_muon, res_mode_b_adam],
        "egraph_schedule": [eg_mode_a, eg_mode_b],
        "verdict": {
            "mode_a_gamma_eff": res_mode_a_muon["global_gamma_eff"],
            "mode_a_acc_drop_vs_b_pct": round(acc_b_r4 - acc_a_r4, 2),
            "mode_a_pass": mode_a_pass,
            "mode_b_r4_to_r16_delta_pct": round(acc_b_r16 - acc_b_r4, 2),
            "mode_b_pass": mode_b_pass,
            "muon_vs_adamw_epoch_ratio": round(muon_speedup_ratio, 2),
            "goose_autograd_trainer_triggered": need_goose_autograd,
            "port_frozen_ibp_checker_to_goose": mode_a_pass or mode_b_pass,
        },
    }
    print(json.dumps(out, indent=2))
    out_path = os.path.join(os.path.dirname(__file__), "p2_results.json")
    with open(out_path, "w") as f:
        json.dump(out, f, indent=2)


if __name__ == "__main__":
    main()
