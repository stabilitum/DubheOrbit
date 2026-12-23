#!/usr/bin/env python3
"""运维显式重排单个失败任务；使用既有 psql 环境认证，禁止自动批量恢复或续期。"""
import argparse
import subprocess
import uuid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("job", type=uuid.UUID)
    args = parser.parse_args()
    # UUID 规范化后只允许十六进制和连字符，数据库标识及连接参数不接受用户插值。
    query = ("SELECT api.recordings_v2_requeue('" + str(args.job)
             + "'::uuid,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::bigint);")
    result = subprocess.run(["psql", "-XAt", "-v", "ON_ERROR_STOP=1"], input=query,
                            text=True, capture_output=True, check=False, timeout=20)
    if result.returncode or result.stdout.strip() != "t":
        raise SystemExit("任务重排被拒绝；仅接受未删除、未到期且已封存来源的失败任务")
    print("任务已重排：" + str(args.job))


if __name__ == "__main__":
    main()
