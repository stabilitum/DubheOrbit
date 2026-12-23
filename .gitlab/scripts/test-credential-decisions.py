"""在 CI 临时数据库中用独立连接验证恢复任务看到的真实事务决议。"""

from contextlib import contextmanager
from subprocess import PIPE, Popen, check_output
from sys import argv
from uuid import uuid4


@contextmanager
def transaction(psql, operation):
    with Popen(psql, stdin=PIPE, stdout=PIPE, text=True) as connection:
        try:
            connection.stdin.write(
                f"BEGIN; SELECT api.record_credential_decision('{operation}'); SELECT 'ready';\n"
            )
            connection.stdin.flush()
            for line in connection.stdout:
                if line.strip() == "ready":
                    break
            else:
                raise RuntimeError("凭据决议写入连接提前终止")
            yield connection
        finally:
            connection.stdin.close()
            if connection.wait(timeout=10) != 0:
                raise RuntimeError("凭据决议写入失败")


def decision(psql, operation):
    return check_output(
        [*psql, "-c", f"SELECT coalesce(api.read_credential_decision('{operation}')::text, 'busy')"],
        text=True, timeout=10,
    ).strip()


def main(socket_dir):
    psql = ["psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-h", socket_dir, "-d", "audit_test"]
    operation = uuid4()
    with transaction(psql, operation):
        assert decision(psql, operation) == "busy"
    assert decision(psql, operation) == "false"
    with transaction(psql, operation) as connection:
        assert decision(psql, operation) == "busy"
        connection.stdin.write("COMMIT;\n")
    assert decision(psql, operation) == "true"
    check_output([*psql, "-c", f"SELECT api.ack_credential_decision('{operation}')"], timeout=10)
    assert decision(psql, operation) == "false"


if __name__ == "__main__":
    main(argv[1])
