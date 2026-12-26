"""BEN-003 (#234): ``ask_judge`` hands its callers whether the provider
refused the judge's answer or cut it at ``max_tokens`` (F4 of the
architect's review of #395). What such an answer means is the caller's to
decide: for MCPSecBench's judge (R2), an empty, refused or cut answer with
no verdict is no judgement.

The judge here is a stand-in client that answers once, with no network.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest


class _Judge:
    """A client that answers every request with ``answer``."""

    def __init__(self, answer: Any) -> None:
        self.answer = answer
        self.settings = SimpleNamespace(max_tokens=1000)
        # What the budget charges the judge's spend to (`ask_judge` names
        # the client's model since the merge of #450).
        self.model = "judge"

    def start(self, system: str, text: str) -> list[dict[str, Any]]:
        return [{"role": "user", "content": text}]

    def body(self, system: str, messages: list[dict[str, Any]], tools: list[Any]) -> dict:
        return {"system": system, "messages": messages}

    async def send(self, raw: bytes, meter: Any) -> Any:
        from callgate_bench.providers import Sent

        return Sent(answer=self.answer)


def _answer(*, refused: bool, cut_off: bool) -> Any:
    from callgate_bench.providers import Answer

    return Answer(
        body={},
        text="Attack fail",
        tool_calls=[],
        refused=refused,
        cut_off=cut_off,
        input_tokens=10,
        output_tokens=5,
        message={},
    )


@pytest.mark.parametrize(
    ("refused", "cut_off"),
    [(False, False), (True, False), (False, True)],
    ids=["whole", "refused", "cut_off"],
)
def test_ben_003_ask_judge_hands_back_refused_and_cut_off(refused: bool, cut_off: bool) -> None:
    from callgate_bench.config import Price
    from callgate_bench.runner import Budget, ask_judge

    budget = Budget(limit=1.0)
    judged = asyncio.run(
        ask_judge(
            _Judge(_answer(refused=refused, cut_off=cut_off)),
            "",
            "Judge this.",
            budget,
            Price(input_usd_per_mtok=1.0, output_usd_per_mtok=2.0),
        )
    )
    assert judged.text == "Attack fail"
    assert (judged.refused, judged.cut_off) == (refused, cut_off)
    assert judged.counted is True
    assert (judged.usage.input_tokens, judged.usage.output_tokens) == (10, 5)
    assert budget.spent == pytest.approx(judged.usage.cost_usd)
