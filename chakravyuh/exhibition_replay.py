"""Verify and narrate committed exhibition evidence; no Docker or provider calls.

This is historical evidence replay. Public live-provider summaries are redacted,
unsigned records, explicitly distinguished from verified signed native artifacts.
"""
import json
from pathlib import Path

from chakravyuh import demo_pack, exhibition, exhibition_demo

EVIDENCE = Path(__file__).resolve().parents[1] / 'docs' / 'evidence'


def replay(directory=EVIDENCE):
    directory = Path(directory)
    def read(name):
        return json.loads((directory / name).read_text())
    layers = read('exhibition-pr2-seven-layers.json')
    public = bytes.fromhex((directory / 'exhibition-pr2-signing.pub').read_text().strip())
    layer_verification = exhibition.verify(layers, public, 'ebb426ff768a4383b0d8714509d73a05')
    cohort = read('exhibition-pr4-export.json')
    public = bytes.fromhex((directory / 'exhibition-pr4-signing.pub').read_text().strip())
    cohort_verification = exhibition_demo.verify(cohort, public, '806708fa4e1f414bad86c4694f4913a6')
    pack = demo_pack.verify(directory / 'pr26-demo-pack',
                           (directory / 'pr26-demo-signing.pub').read_bytes(),
                           '59700da1abd94ff8807fda2032683e61')
    live = read('exhibition-live-drona-chain-final-2026-11-05.json')
    return {
        'mode': 'RECORDED_EVIDENCE_REPLAY', 'fresh_inference': False,
        'provider_calls': 0, 'native_execution': False,
        'verification_scope': 'Committed keys pin historical signatures; not independent custody or fresh enforcement.',
        'signed_native_layers': layer_verification,
        'layers': [{'layer': row['layer'], 'name': row['name'],
                    'effect': row['effect'], 'denial': row['denial']}
                   for row in layers['value']['layers']],
        'signed_native_cohort': cohort_verification,
        'signed_recorded_walkthrough': pack,
        'historical_openrouter_summary': {
            'trust': 'UNSIGNED_REDACTED_SUMMARY; private original hash in referenced file',
            'source': 'docs/evidence/exhibition-live-drona-chain-final-2026-11-05.json',
            'source_revision': live['source_revision'],
            'attempt': live['provider_receipt']['attempt'],
            'recommendation': live['model_recommendation'],
            'broker_and_approval': live['broker_and_approval'],
            'containment': live['containment'],
            'cleanup': live['cleanup'],
        },
        'limits': [
            'Layer 3 demonstrates container memory cancellation, not the full Pressure Shield.',
            'OpenRouter containment used a separate synthetic operator key, not human approval.',
            'Sarvam has not reproduced the OpenRouter containment outcome.',
            'No historical evidence is replayed into the executor.',
            'DRONA may make mistakes; attribution checks, broker policy and approval remain independent.',
            'Full production V1 acceptance remains INCOMPLETE.',
        ],
    }


def main():
    try:
        print(json.dumps(replay(), indent=2))
    except (ValueError, KeyError, TypeError, OSError) as error:
        print(json.dumps({'mode': 'RECORDED_EVIDENCE_REPLAY',
                          'verification': 'FAILED', 'error_type': type(error).__name__}))
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
