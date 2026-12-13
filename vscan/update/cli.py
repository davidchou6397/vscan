"""CLI for the update subsystem.

  watch : check repos for new commits/releases and print a proposal (no changes)
  apply : run tests + rebuild — ONLY with the explicit --approve flag a human sets

Examples:
  python -m vscan.update.cli watch --repo RuoJi6/ARTEX --repo you/vscan \
      --state .vscan_update_state.json
  python -m vscan.update.cli apply --approve \
      --test "python -m pytest -q" --build "pip install -e ."

Watch never changes anything. Apply refuses without --approve, and runs tests
before the build, aborting if they fail.
"""
from __future__ import annotations

import argparse
import json
import sys

from .monitor import GitHubMonitor
from .llm import LlmClient
from .proposer import UpdateProposer
from .apply import apply_update, NotApproved


def _watch(args) -> int:
    monitor = GitHubMonitor(state_path=args.state)
    proposer = UpdateProposer(monitor, LlmClient())
    any_new = False
    out = []
    for repo in args.repo:
        proposal = proposer.propose(repo)
        if proposal is None:
            print(f"[{repo}] 無新更新。")
            continue
        any_new = True
        if args.json:
            out.append(proposal.to_dict())
        else:
            print(f"\n=== {repo} 有新更新（狀態：{proposal.status}）===")
            for u in proposal.updates:
                print(f"  [{u['kind']}] {u['ref']} {u['title']} ({u['date']})")
            print("\n--- 提案（需人工核准，尚未套用）---")
            print(proposal.summary)
            print(f"\n相關性：{proposal.relevance}")
            print("\n核准後才 rebuild：python -m vscan.update.cli apply --approve "
                  "--test \"...\" --build \"...\"")
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if any_new else 0


def _apply(args) -> int:
    if not args.approve:
        print("拒絕：apply 需要 --approve（請先審閱 watch 的提案並明確核准）。")
        return 2
    try:
        ok, steps = apply_update(approved=True, test_cmd=args.test, build_cmd=args.build)
    except NotApproved as exc:
        print(str(exc))
        return 2
    for s in steps:
        print(f"[{s.label}] exit={s.returncode}  cmd={s.command}")
        if s.returncode != 0:
            print(s.output)
    print("結果：" + ("成功，已 rebuild。" if ok else "失敗（測試或建置未通過），未完成 rebuild。"))
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="vscan-update", description="VScan 更新監控（人在迴路）")
    sub = p.add_subparsers(dest="cmd", required=True)

    w = sub.add_parser("watch", help="檢查 repo 是否有新更新並產生提案（不做任何變更）")
    w.add_argument("--repo", action="append", required=True, help="owner/repo（可重複）")
    w.add_argument("--state", help="狀態檔路徑（記錄上次看到的 commit/release）")
    w.add_argument("--json", action="store_true", help="以 JSON 輸出提案")
    w.set_defaults(func=_watch)

    a = sub.add_parser("apply", help="核准後執行測試＋rebuild（需 --approve）")
    a.add_argument("--approve", action="store_true", help="人工明確核准（必填，否則拒絕）")
    a.add_argument("--test", help="測試指令（先跑；失敗則中止）")
    a.add_argument("--build", help="建置/部署指令（測試通過後才跑）")
    a.set_defaults(func=_apply)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
