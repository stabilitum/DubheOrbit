"""本机隔离环境的 IAM 压测。仅记录聚合指标，不输出身份材料或响应内容。"""
import argparse
import concurrent.futures
import http.client
import json
import math
import os
import platform
import threading
import time
from collections import Counter, defaultdict

PATHS = ('usage/users?page=1&pageSize=20', 'usage/user-groups/tree', 'usage/roles')
RESOURCE_PATHS = ('users/me', 'my-assets/devices?page=1&pageSize=20', 'my-assets/credentials?page=1&pageSize=20')
ACTIVITY = 'auth/activity'
SUITES = {'directory': PATHS, 'resources': RESOURCE_PATHS, 'mixed': PATHS * 3 + (ACTIVITY,)}
CLOCK = time.perf_counter_ns
SECOND = 1_000_000_000


def quantiles(hist):
    result, seen, total = {}, 0, hist.total()
    for us, count in sorted(hist.items()):
        seen += count
        for rank in (50, 95, 99):
            if rank not in result and seen >= math.ceil(total * rank / 100):
                result[rank] = us / 1000
    return result


class Metrics:
    def __init__(self):
        self.status = Counter()
        self.queue, self.http, self.total = Counter(), Counter(), Counter()
        self.server = Counter()
        self.size = 0

    def record(self, outcome, due, start, finish, size, server_us=None):
        self.status[outcome] += 1
        self.queue[(start - due) // 1000] += 1
        self.http[(finish - start) // 1000] += 1
        self.total[(finish - due) // 1000] += 1
        self.size += size
        if server_us is not None:
            self.server[server_us] += 1

    def summary(self):
        return dict(status=self.status, queue_ms=quantiles(self.queue), http_ms=quantiles(self.http),
                    total_ms=quantiles(self.total), response_bytes=self.size,
                    server_ms=quantiles(self.server), server_samples=self.server.total())


def passes(metrics, source, minimum):
    if source not in ('hit', 'origin', 'request', 'renewed') or metrics.status['ok'] < minimum:
        return False
    if metrics.status.total() != metrics.status['ok'] or metrics.server.total() != metrics.status.total():
        return False
    p95, p99 = (5, 10) if source == 'hit' else (20, 40)
    measured = quantiles(metrics.server)
    return measured[95] <= p95 and measured[99] <= p99


def run(args, cookies, seconds, csrf=()):
    paths = SUITES[args.suite]
    local = threading.local()
    lock = threading.Lock()
    metrics = defaultdict(Metrics)
    classified = defaultdict(Metrics)
    capacity = threading.BoundedSemaphore(args.clients * 2)
    begin = CLOCK()
    end = begin + seconds * SECOND

    def request(i, due, subject):
        path = paths[i % len(paths)]
        start = CLOCK()
        outcome, size = 'transport', 0
        source, server_us = 'unknown', None
        try:
            if start - due >= args.timeout * SECOND:
                outcome = 'queue_timeout'
                return
            if not hasattr(local, 'conn'):
                local.conn = http.client.HTTPConnection('127.0.0.1', args.port, timeout=args.timeout)
            conn = local.conn
            method = 'POST' if path == ACTIVITY else 'GET'
            index = subject % len(cookies)
            headers = {'Cookie': cookies[index]}
            if method == 'POST':
                headers['X-CSRF-Token'] = csrf[index]
            conn.request(method, '/api/v1/' + path, headers=headers)
            response = conn.getresponse()
            category = response.getheader('x-adms-directory')
            if path == ACTIVITY:
                if category == 'renewed':
                    source = 'renewed'
            elif category in ('hit', 'origin'):
                source = category
            elif args.suite == 'resources':
                source = 'request'
            elapsed_us = response.getheader('x-adms-server-us', '')
            if elapsed_us.isascii() and elapsed_us.isdigit() and len(elapsed_us) <= 12:
                server_us = int(elapsed_us)
            data = response.read()
            size = len(data)
            if response.status != 200:
                outcome = str(response.status)
            else:
                body = json.loads(data)
                outcome = 'ok' if isinstance(body, dict) and body.get('code') == 0 else 'business'
        except TimeoutError:
            outcome = 'timeout'
        except (OSError, http.client.HTTPException, ValueError):
            outcome = 'transport'
        finally:
            finish = CLOCK()
            if finish - due >= args.timeout * SECOND and outcome == 'ok':
                outcome = 'timeout'
            if outcome in ('transport', 'timeout') and hasattr(local, 'conn'):
                local.conn.close()
            with lock:
                metrics[path].record(outcome, due, start, finish, size, server_us)
                classified[path, source].record(outcome, due, start, finish, size, server_us)
            if args.rps:
                capacity.release()

    def closed(i):
        subject = i
        while (due := CLOCK()) < end:
            request(i, due, subject)
            i += 1

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.clients) as pool:
        if args.rps:
            for i in range(seconds * args.rps):
                due = begin + i * SECOND // args.rps
                while (remaining := due - CLOCK()) > 0:
                    time.sleep(remaining / SECOND)
                if capacity.acquire(blocking=False):
                    pool.submit(request, i, due, i // len(paths))
                else:
                    with lock:
                        metrics[paths[i % len(paths)]].status['dropped'] += 1
        else:
            list(pool.map(closed, range(args.clients)))
    elapsed = (CLOCK() - begin) / SECOND
    ok = sum(item.status['ok'] for item in metrics.values())
    count = sum(item.status.total() for item in metrics.values())
    offered = seconds * args.rps if args.rps else count
    accepted = None
    if args.require_source:
        accepted = offered == count == ok
        for path in dict.fromkeys(paths):
            required = 'renewed' if path == ACTIVITY else args.require_source
            accepted &= (passes(classified[path, required], required, args.minimum)
                         and not classified[path, 'unknown'].status
                         and metrics[path].server.total() == metrics[path].status.total())
    distribution = {}
    for path in dict.fromkeys(paths):
        successful = metrics[path].status['ok']
        distribution[path] = {source: classified[path, source].status['ok'] / successful if successful else None
                              for source in ('hit', 'origin', 'request', 'renewed', 'unknown')}
    return dict(elapsed_s=elapsed, offered=offered, offered_rps=offered / seconds,
                success_fractions=distribution,
                unaccounted=offered - count, ok_rps=ok / elapsed, failures=offered - ok,
                accepted=accepted, classified={f'{path}/{source}': item.summary()
                                               for (path, source), item in classified.items()},
                endpoints={k: v.summary() for k, v in metrics.items()})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--clients', type=int, default=100)
    parser.add_argument('--rps', type=int, default=1000, help='0 表示闭环')
    parser.add_argument('--warmup', type=int, default=120)
    parser.add_argument('--seconds', type=int, default=600)
    parser.add_argument('--rounds', type=int, default=3)
    parser.add_argument('--timeout', type=int, default=2)
    parser.add_argument('--suite', choices=tuple(SUITES), default='directory')
    parser.add_argument('--allow-test-renewals', action='store_true', help='仅限隔离环境，允许续期测试会话')
    parser.add_argument('--require-source', choices=['hit', 'origin', 'request'])
    parser.add_argument('--minimum', type=int, default=1000)
    parser.add_argument('--label', choices=['legacy', 'core', 'identity'], required=True)
    args = parser.parse_args()
    if (args.suite == 'mixed') != args.allow_test_renewals:
        parser.error('混合场景必须单独指定 --allow-test-renewals，严禁使用生产会话')
    if args.require_source and (args.suite == 'resources') != (args.require_source == 'request'):
        parser.error('资源与权限场景只能按完整请求验收，目录场景按命中或回源验收')
    cookies = os.environ.get('ADMS_BENCH_COOKIES', '').splitlines()
    csrf = os.environ.get('ADMS_BENCH_CSRF', '').splitlines()
    if args.suite == 'mixed' and (len(csrf) != len(cookies) or any(
            len(value) != 43 or not value.isascii() or not value.isprintable() for value in csrf)):
        parser.error('混合压测需要按会话顺序逐行提供 ADMS_BENCH_CSRF')
    if (not 1 <= args.port <= 65535 or not 1 <= args.clients <= 512 or not 0 <= args.rps <= 5000
            or min(args.warmup, args.seconds, args.rounds, args.timeout, args.minimum) < 1 or not cookies
            or any(not c.isascii() or not c.isprintable() or '=' not in c for c in cookies)):
        parser.error('参数或本机隔离环境的 ADMS_BENCH_COOKIES 无效')
    print(json.dumps(dict(config=vars(args), cpu=os.cpu_count(), platform=platform.platform(),
                          subjects=len(cookies))), flush=True)
    failed = False
    for index in range(args.rounds):
        for phase, length in [('warmup', args.warmup), ('measure', args.seconds)]:
            report = run(args, cookies, length, csrf)
            print(json.dumps(dict(round=index+1, phase=phase, **report)), flush=True)
            failed |= bool(report['failures'] or not report['offered'])
            failed |= phase == 'measure' and report['accepted'] is False
    raise SystemExit(int(failed))


if __name__ == '__main__':
    main()
