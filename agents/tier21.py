# agents/tier21.py — UCB1 Contextual Bandit (LearningEngine)
import sys, os, json, math
dw = sys.modules.get("darkwp") or sys.modules.get("__main__")
Agent = dw.Agent

UCB_FILE = "darkwp_ucb.json"
_BANDIT = {}
try:
    if os.path.exists(UCB_FILE):
        _BANDIT = json.load(open(UCB_FILE, encoding="utf-8")) or {}
except Exception:
    _BANDIT = {}


def _ctx(bus):
    try:
        tech = sorted([str(t).split("=")[0].strip().lower()
                       for t in (bus.data.get("tech") or [])])[:2]
        return (",".join(tech) or "generic") + "|" + str(bus.data.get("waf") or "none")
    except Exception:
        return "generic|none"


_orig_weight = getattr(dw.Bus, "weight", None)


def _weight(self, typ):
    base = 1.0
    try:
        if _orig_weight: base = float(_orig_weight(self, typ))
    except Exception:
        base = 1.0
    try:
        ctx = _ctx(self)
        loc = (self.data.get("bandit") or {}).get(ctx, {})
        st = loc.get(typ) or _BANDIT.get(ctx, {}).get(typ)
        if st and st[1] > 0:
            plays = st[1]; wins = st[0]
            pool = loc if loc else _BANDIT.get(ctx, {})
            total = sum(v[1] for v in pool.values()) + 1
            ucb = (wins / plays) + math.sqrt(2.0 * math.log(max(1, total)) / plays)
            return max(0.05, 0.5 * base + 0.5 * (0.5 + ucb))
    except Exception:
        pass
    return base


try:
    if not getattr(dw.Bus, "_ucb_weight_patched", False):
        dw.Bus.weight = _weight
        dw.Bus._ucb_weight_patched = True
except Exception:
    pass


_orig_qupdate = getattr(dw.Bus, "qupdate", None)


def _qupdate(self, typ, reward, *a, **kw):
    try:
        ctx = _ctx(self)
        band = self.data.setdefault("bandit", {})
        st = band.setdefault(ctx, {}).setdefault(typ, [0, 0])
        st[1] += 1
        if reward and float(reward) >= 0.5: st[0] += 1
        g = _BANDIT.setdefault(ctx, {}).setdefault(typ, [0, 0])
        g[1] += 1
        if reward and float(reward) >= 0.5: g[0] += 1
    except Exception:
        pass
    if _orig_qupdate:
        return _orig_qupdate(self, typ, reward, *a, **kw)


try:
    if not getattr(dw.Bus, "_ucb_q_patched", False):
        dw.Bus.qupdate = _qupdate
        dw.Bus._ucb_q_patched = True
except Exception:
    pass


class LearningAgent(Agent):
    name = "LearningAgent"
    def followup(self, bus, http):
        try:
            out = {k: {t: list(v) for t, v in d.items()} for k, d in _BANDIT.items()}
            for ctx, types in (bus.data.get("bandit") or {}).items():
                for typ, st in types.items():
                    g = out.setdefault(ctx, {}).setdefault(typ, [0, 0])
                    g[0] += st[0]; g[1] += st[1]
            with open(UCB_FILE, "w", encoding="utf-8") as fh:
                json.dump(out, fh, ensure_ascii=False, indent=2)
            bus.log("  [ucb] bandit kaydedildi -> %s" % UCB_FILE)
        except Exception:
            pass
