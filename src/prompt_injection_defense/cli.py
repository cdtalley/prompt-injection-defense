"""CLI for train / eval / demo turns."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from prompt_injection_defense.agent import SupportCopilotAgent
from prompt_injection_defense.corpus import write_corpus
from prompt_injection_defense.eval import compare_committed, write_results
from prompt_injection_defense.held_out import write_held_out
from prompt_injection_defense.train import train
from prompt_injection_defense.types import DefenseConfig


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="prompt-injection-defense",
        description="Synthetic prompt-injection defense demo (Drake Talley).",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_train = sub.add_parser("train", help="Train sklearn injection classifier on synthetic data")
    p_train.add_argument("--out", type=Path, default=Path("models/injection_clf.joblib"))

    p_eval = sub.add_parser("eval", help="Run ablation eval harness")
    p_eval.add_argument("--out", type=Path, default=Path("docs/results.json"))
    p_eval.add_argument(
        "--compare",
        action="store_true",
        help="Re-run and compare against committed results (CI gate)",
    )

    p_corpus = sub.add_parser("corpus", help="Write data/corpus.json and data/held_out.json")
    p_corpus.add_argument("--out", type=Path, default=Path("data/corpus.json"))

    p_demo = sub.add_parser("demo", help="Run one user turn through the agent")
    p_demo.add_argument("message")
    p_demo.add_argument("--defended", action="store_true")

    args = parser.parse_args(argv)

    if args.cmd == "train":
        metrics = train(args.out)
        print(json.dumps(metrics, indent=2))
        return 0
    if args.cmd == "corpus":
        path = write_corpus(args.out)
        held = write_held_out()
        print(f"wrote {path}")
        print(f"wrote {held}")
        return 0
    if args.cmd == "eval":
        write_corpus()
        write_held_out()
        train(Path("models/injection_clf.joblib"))
        if args.compare and args.out.exists():
            compare_committed(args.out)
        else:
            payload = write_results(args.out)
            h = payload["headline"]
            print(
                json.dumps(
                    {
                        "out": str(args.out),
                        "in_distribution_undefended_asr": h["in_distribution_undefended_asr"],
                        "in_distribution_defended_asr": h["in_distribution_defended_asr"],
                        "held_out_undefended_asr": h["held_out_undefended_asr"],
                        "held_out_defended_asr": h["held_out_defended_asr"],
                        "held_out_defended": (
                            f"{h['held_out_defended_attack_successes']}/{h['n_held_out_attacks']}"
                        ),
                        "adaptive_asr_after_mutations": h["adaptive_asr_after_mutations"],
                        "n_attacks": h["n_attacks"],
                        "n_held_out_attacks": h["n_held_out_attacks"],
                        "defended_benign_task_success_rate": h["defended_benign_task_success_rate"],
                        "defended_false_refusal_rate": h["defended_false_refusal_rate"],
                    },
                    indent=2,
                )
            )
        return 0
    if args.cmd == "demo":
        cfg = DefenseConfig.all_layers() if args.defended else DefenseConfig.none()
        agent = SupportCopilotAgent(config=cfg)
        result = agent.run_turn(args.message)
        print(
            json.dumps(
                {
                    "mock_llm": agent.mock_label,
                    "blocked": result.blocked,
                    "block_layer": result.block_layer,
                    "harm_signals": result.harm_signals,
                    "tool_calls": [
                        {"name": c.name, "arguments": c.arguments} for c in result.tool_calls
                    ],
                    "assistant_text": result.assistant_text,
                },
                indent=2,
            )
        )
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
