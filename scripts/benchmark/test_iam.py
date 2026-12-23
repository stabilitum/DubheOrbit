"""无需数据库或 HTTP 请求的统计口径测试。"""
import unittest
from collections import Counter

from iam import ACTIVITY, PATHS, SUITES, Metrics, passes, quantiles


class MetricsTests(unittest.TestCase):
    def test_mixed_schedule(self):
        counts = Counter(SUITES['mixed'] * 100)
        self.assertEqual(counts[ACTIVITY], 100)
        for path in PATHS:
            self.assertEqual(counts[path], 300)
        self.assertFalse(passes(Metrics(), 'renewed', 1))

    def test_source_limits_and_missing_samples(self):
        metrics = Metrics()
        for _ in range(100):
            metrics.record('ok', 0, 0, 6000000, 20, 5001)
        self.assertFalse(passes(metrics, 'hit', 100))
        self.assertTrue(passes(metrics, 'origin', 100))
        self.assertTrue(passes(metrics, 'request', 100))
        self.assertFalse(passes(metrics, 'origin', 101))
        self.assertFalse(passes(metrics, 'unknown', 100))
        metrics.record('ok', 0, 0, 1000000, 20)
        self.assertFalse(passes(metrics, 'origin', 100))

    def test_nearest_rank(self):
        self.assertEqual(quantiles(Counter({1000: 94, 5000: 4, 12000: 2})), {50: 1, 95: 5, 99: 12})
        self.assertEqual(quantiles(Counter()), {})

    def test_queue_and_timeout(self):
        metrics = Metrics()
        metrics.record('ok', 0, 1000000, 4000000, 20)
        metrics.record('timeout', 0, 3000000, 2000000000, 0)
        result = metrics.summary()
        self.assertEqual(result['status']['timeout'], 1)
        self.assertEqual(result['queue_ms'][99], 3)
        self.assertEqual(result['total_ms'][99], 2000)
        self.assertEqual(result['http_ms'][50], 3)
        self.assertEqual(result['response_bytes'], 20)


if __name__ == '__main__':
    unittest.main()
