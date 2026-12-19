"""Binary alert decision at a fixed operational threshold, with abstentions explicit."""


def measures(rows):
    counts = {x: sum(r["result"] == x for r in rows) for x in ("TP", "FP", "TN", "FN")}
    tp, fp, _tn, fn = counts.values()

    def ratio(a, b):
        return a / b if b else None

    return dict(
        counts,
        n=len(rows),
        precision=ratio(tp, tp + fp),
        recall=ratio(tp, tp + fn),
        f1=ratio(2 * tp, 2 * tp + fp + fn),
        unknown=sum(r["score"] is None for r in rows),
    )


def classify(label, score):
    if label not in (0, 1):
        raise ValueError("Nhãn không hợp lệ")
    high = score is not None and score >= 50
    return ("TP" if label else "FP") if high else ("FN" if label else "TN")
