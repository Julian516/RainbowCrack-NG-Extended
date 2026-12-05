"""Read-only acceptance check for a completed rtgen job, before retiring its textfiles."""
import argparse
import json
import math
import time
from urllib.parse import urlencode
from urllib.request import urlopen


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--url", default="http://127.0.0.1:8428")
    p.add_argument("--campaign", required=True)
    p.add_argument("--job", required=True)
    p.add_argument("--algorithm", required=True)
    p.add_argument("--workers", required=True, type=int)
    p.add_argument("--start", type=float, help="Unix seconds before generation began")
    p.add_argument("--end", type=float, help="Unix seconds after the final scrape (default now)")
    p.add_argument("--print-queries", action="store_true")
    a = p.parse_args()
    labels = {"campaign_id": a.campaign, "job_id": a.job, "algorithm": a.algorithm, "thread": ""}
    selector = "{" + ",".join(k + "=" + json.dumps(v, ensure_ascii=False) for k, v in labels.items()) + "}"

    def metric(name):
        return "mirage_" + name + selector

    def summed(name):
        return f"sum({metric(name)})"

    def rate(name):
        return f"sum(rate({metric(name)}[1m]))"

    done = f'({summed("chains_resumed")} + {summed("chains_completed_total")})'
    goal = summed("chains_target")
    speed = rate("chains_completed_total")
    queries = {
        "hashes_per_second": rate("hashes_total"),
        "hashes": summed("hashes_total"),
        "chains_per_second": speed,
        "completed_including_resume": done,
        "progress_percent": f"100 * {done} / {goal}",
        "elapsed_seconds": f'max({metric("elapsed_seconds")})',
        "eta_seconds": f"({goal} - {done}) / ({speed} > 0)",
    }
    if a.print_queries:
        for label, expr in queries.items():
            print(f"{label}\t{expr}")
        return
    end = a.end or time.time()
    if not a.start or a.start >= end or a.workers < 1:
        p.error("provide --start before --end and a positive worker count")

    def api(method, **params):
        url = a.url.rstrip("/") + "/api/v1/" + method + "?" + urlencode(params)
        with urlopen(url, timeout=30) as resp:
            answer = json.load(resp)
        if answer.get("status") != "success":
            raise ValueError(answer)
        return answer["data"]["result"]

    def final(name):
        rows = api("query", query=metric(name), time=end)
        values = {row["metric"]["rank"]: float(row["value"][1]) for row in rows}
        if len(rows) != a.workers or set(values) != {str(i) for i in range(a.workers)}:
            raise ValueError(f"{name}: expected {a.workers} distinct ranks, got {len(rows)} series, ranks {sorted(values)}")
        return values

    raw = {name: final(name) for name in (
        "run_active", "run_success", "chains_started_total", "chains_completed_total",
        "chains_written_total", "chains_resumed", "chains_target", "chain_length",
        "hashes_total", "reductions_total")}
    for rank in raw["run_active"]:
        r = {name: values[rank] for name, values in raw.items()}
        done_now = r["chains_completed_total"]
        if not (r["run_active"] == 0 and r["run_success"] == 1
                and r["chains_started_total"] == done_now == r["chains_written_total"]
                and done_now + r["chains_resumed"] == r["chains_target"]
                and r["hashes_total"] == r["reductions_total"] == done_now * (r["chain_length"] - 1)):
            raise ValueError(f"inconsistent final counters for rank {rank}: {r}")

    def history(expr):
        # Bound response size for multi-day jobs. Use a short window for very short runs.
        step = max(5, math.ceil((end - a.start) / 3000))
        rows = api("query_range", query=expr, start=a.start, end=end, step=step)
        return [float(v) for row in rows for _, v in row["values"] if math.isfinite(float(v))]

    if max(history(f'sum({metric("run_active")})'), default=0) < 1:
        raise ValueError("no active generation sample in this time window")
    for name, expr in queries.items():
        values = history(expr)
        if not values:
            raise ValueError(f"{name}: no finite historical samples")
        if name in ("chains_per_second", "hashes_per_second") and max(values) <= 0:
            raise ValueError(f"{name}: no measurable throughput in this time window")
        print(f"{name}: {len(values)} samples, min={min(values):.6g}, max={max(values):.6g}")
    print(f"Final counters and history verified for {a.workers} ranks, job {a.job}.")


if __name__ == "__main__":
    main()
