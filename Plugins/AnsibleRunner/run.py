"""执行上游控制器；stdin 只接受执行器重建的 play，不接受上传文件或配置路径。"""
import json
import os
from pathlib import Path
import resource
import sys

root = Path(__file__).resolve().parent
sys.path.insert(0, str(root / "runtime"))
sys.dont_write_bytecode = True
limit = int(sys.argv[1]) * 1024 * 1024
resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
os.umask(0o077)
work = Path.cwd()
config = work / "ansible.cfg"
config.write_text("[defaults]\n", encoding="ascii")
os.environ.update(HOME=str(work), ANSIBLE_LOCAL_TEMP=str(work / "tmp"),
                  ANSIBLE_CONFIG=str(config), ANSIBLE_NOCOLOR="1", ANSIBLE_FORKS="1")
play = json.load(sys.stdin)
playfile = work / "play.json"
playfile.write_text(json.dumps(play), encoding="utf-8")
from ansible.cli.playbook import main
main(["ansible-playbook", "-i", "localhost,", "-c", "local", str(playfile)])
