"""Turn detected upstream changes into a human-reviewed update proposal.

Flow: monitor detects changes → (optional) LLM summarizes them and says which
are relevant to VScan's DETECTION capability → a proposal is produced with
status "pending_approval". Nothing is applied. A human reads the proposal and
approves before anything is rebuilt (see apply.py).

The LLM is instructed to suggest only defensive/detection improvements and to
never propose attack/exploit/weaponization features — keeping the self-update
loop on the right side of VScan's boundary.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .monitor import GitHubMonitor, Update
from .llm import LlmClient

SYSTEM_PROMPT = (
    "你是防禦型資安工具 VScan 的維護助手。VScan 只做弱點偵測、CVE 比對、授權範圍內的"
    "非破壞性驗證與報告，絕不加入攻擊、漏洞利用(exploit)、自主攻擊鏈或任何武器化功能。"
    "面對上游開源專案(可能是攻擊型框架)的更新，你只借鏡其架構與偵測想法，不照抄程式碼。"
    "請輸出三段：1) 這次上游更新重點；2) 哪些對 VScan 的偵測/報告有幫助、建議如何借鏡；"
    "3) 風險與注意事項。若某項更新屬於攻擊/利用能力，明確標示『不採用（越界）』。"
)


@dataclass
class UpdateProposal:
    repo: str
    updates: list[dict]
    summary: str
    relevance: str
    status: str = "pending_approval"
    approved: bool = False

    def to_dict(self) -> dict:
        return {
            "repo": self.repo, "updates": self.updates, "summary": self.summary,
            "relevance": self.relevance, "status": self.status, "approved": self.approved,
        }


class UpdateProposer:
    def __init__(self, monitor: GitHubMonitor, llm: LlmClient | None = None):
        self.monitor = monitor
        self.llm = llm or LlmClient()

    def propose(self, repo: str) -> UpdateProposal | None:
        updates = self.monitor.check(repo)
        if not updates:
            return None

        changelog = "\n".join(
            f"[{u.kind}] {u.ref} {u.title} ({u.date})" for u in updates)
        summary = self.llm.summarize(
            SYSTEM_PROMPT,
            f"上游 repo：{repo}\n偵測到的更新：\n{changelog}\n請依系統指示整理成提案。")

        if summary is None:
            summary = f"（未設定或無法連到 LLM，僅列出變更，待人工判讀）\n{changelog}"
            relevance = "未評估：請設定 VSCAN_LLM_* 讓 LLM 協助，或人工判斷。"
        else:
            relevance = "見上方 LLM 提案。"

        return UpdateProposal(
            repo=repo, updates=[u.to_dict() for u in updates],
            summary=summary, relevance=relevance)
