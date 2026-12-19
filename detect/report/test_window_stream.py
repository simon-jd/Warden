"""Window aggregation must preserve identity, time precision and all validation."""
from contextlib import redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
import random
import tempfile
import unittest
from unittest.mock import patch

from detect.report import detection_metrics as metrics


START = '2026-11-16T00:00:00Z'
END = '2026-11-23T00:00:00Z'


def rows(n):
    rng = random.Random(1122)
    for i in range(n):
        yield {'alert_id': f'collector-β-{i}', 'rule_id': f'rule-{i % 100}',
               'alerted_at': f'2026-11-17T01:02:{i % 60:02}.{i:09d}+00:00',
               'disposition': rng.choice(['unreviewed', 'true_positive', 'false_positive'])}


class WindowTest(unittest.TestCase):
    def test_dedup_matches_full_event_index(self):
        original = list(rows(10000))
        stream = original + original[::3] + original[-5:]
        random.Random(9).shuffle(stream)
        ref = metrics._events(stream, metrics._NORMAL_FIELDS, 'alert_id', 'alerted_at', metrics.timestamp_ns(END))
        got = metrics.normal_window_metrics(iter(stream), START, END)
        self.assertEqual(len(ref), got['alert_count'])
        for label, count in got['counts'].items():
            self.assertEqual(sum(item['disposition'] == label for item, _ in ref.values()), count)

    def test_distinct_timestamp_spelling_and_mutable_input(self):
        base = next(rows(1))
        for update in ({'alerted_at': base['alerted_at'].replace('+00:00','Z')},
                       {'rule_id': 'changed'}, {'disposition': 'unreviewed' if base['disposition'] != 'unreviewed' else 'true_positive'}):
            def reused():
                item = base.copy()
                yield item
                item.update(update)
                yield item
            with self.assertRaisesRegex(metrics.MetricsError, 'conflicting duplicate'):
                metrics.normal_window_metrics(reused(), START, END)

    def test_late_failure_never_emits_a_partial_json_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp, 'empty')
            empty.touch()
            normal = Path(tmp, 'alerts')
            args = ['--executions', str(empty), '--alerts', str(empty), '--observed-until', END,
                    '--normal-start', START, '--normal-end', END, '--normal-alerts', str(normal)]
            prefix = ''.join(json.dumps(r)+'\n' for r in rows(128)).encode()
            tail = json.dumps(next(rows(1))).encode()
            for bad in (b'{"x":1,"x":2}', b'\xff', b'[]', b'{"x":NaN}', b'\n', b'{}',
                        json.dumps(dict(next(rows(1)), alerted_at=END)).encode()):
                normal.write_bytes(prefix+bad)
                out = io.StringIO()
                with redirect_stdout(out), redirect_stderr(io.StringIO()):
                    self.assertEqual(metrics.main(args), 2)
                self.assertEqual(out.getvalue(), '')
            normal.write_bytes(prefix+tail)
            with patch.object(metrics,'MAX_RECORDS',128):
                with self.assertRaisesRegex(metrics.MetricsError,'count exceeds'):
                    metrics.normal_window_metrics(metrics.iter_jsonl(normal), START, END)
            self.assertEqual(len(metrics.read_jsonl(normal)),129)
