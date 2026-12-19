import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
for mode, reports in d.items():
    print("==", mode)
    for r in reports:
        keys = ["topic","a_snapshots","b_snapshots","rows_a","rows_b","common","only_a","only_b",
                "label_diffs","static_metric_diffs","allowed_diffs","b_later_snapshot_rows","b_later_removed"]
        print("  ", {k: r.get(k) for k in keys if k in r})
        if r.get("error"): print("   ERROR", r["error"])
        if r.get("label_diff_sample"): print("   label_sample", r["label_diff_sample"])
        if r.get("static_metric_diff_sample"): print("   static_sample", r["static_metric_diff_sample"])
        if r.get("allowed_diff_sample"): print("   allowed_sample", r["allowed_diff_sample"])