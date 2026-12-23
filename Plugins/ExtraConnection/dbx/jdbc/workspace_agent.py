"""发布 Agent 的有界集成用例客户端；不输出连接参数。"""
import json
import subprocess


class Agent:
    def __init__(self, args):
        self.proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.seq = 0

    def send(self, method, **kwargs):
        self.seq += 1
        self.proc.stdin.write(json.dumps(dict(jsonrpc='2.0', id=self.seq, method=method,
                                        params={'agentSessionId': 'tab', **kwargs})) + '\n')
        self.proc.stdin.flush()
        return self.seq

    def read(self):
        return json.loads(self.proc.stdout.readline())

    def call(self, method, **params):
        request_id = self.send(method, **params)
        result = self.read()
        if result['id'] != request_id or 'error' in result:
            raise AssertionError(f'{method} 未成功')
        return result['result']

    def query(self, sql, size=4):
        return self.call('execute_query_page', sql=sql, pageSize=size, maxRows=20, timeoutSecs=12)


    def close(self):
        self.proc.kill()
        self.proc.wait()
