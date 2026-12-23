#!/usr/bin/env python3
"""CI 隔离验证独立录像框架的配置、资源拒绝及依赖探针，不连接数据库。"""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import concurrent.futures
import time
import stat
import base64
import struct
import zlib
import shlex
import re
from types import SimpleNamespace
from unittest.mock import patch

root = Path(__file__).resolve().parents[2]
renderer = root / "Plugins/recordingsManager/scripts/render-config.py"
spec = importlib.util.spec_from_file_location("recordings_config", renderer)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
binary = root / "RDaemon/target/debug/recordings-manager"
tools = root / "Plugins/recordingsManager/bin"

for device, paths, accepted in [(None, [], True),
        ("/dev/dri/renderD128", ["/dev/dri/renderD128"], True),
        (None, ["/dev/nvidia0", "/dev/nvidiactl"], True),
        (None, ["/dev"], False), (None, ["/dev/dri/*"], False),
        ("/dev/dri/renderD128", [], False),
        (None, ["/dev/nvidia0", "/dev/nvidia0"], False)]:
    try:
        module.validate_devices(device, paths)
    except ValueError:
        assert not accepted
    else:
        assert accepted

device_spec = importlib.util.spec_from_file_location("recordings_devices", renderer.with_name("render-devices.py"))
device_module = importlib.util.module_from_spec(device_spec)
device_spec.loader.exec_module(device_module)
assert "DeviceAllow=" not in device_module.directives({})
with patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFCHR | 0o660, st_gid=44)), \
        patch.object(device_module.grp, "getgrgid", return_value=SimpleNamespace(gr_name="render")):
    unit = device_module.directives({"hardwareDevice": "/dev/dri/renderD128",
                                     "deviceAllowlist": ["/dev/dri/renderD128"]})
    assert "DeviceAllow=/dev/dri/renderD128 rw" in unit and "SupplementaryGroups=render" in unit
for mode, group in [(stat.S_IFDIR | 0o777, "render"), (stat.S_IFLNK | 0o777, "render"),
                    (stat.S_IFCHR | 0o660, "root"), (stat.S_IFCHR | 0o660, "disk")]:
    with patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=mode, st_gid=0)), \
            patch.object(device_module.grp, "getgrgid", return_value=SimpleNamespace(gr_name=group)):
        try:
            device_module.directives({"deviceAllowlist": ["/dev/nvidia0"]})
        except ValueError:
            pass
        else:
            raise AssertionError("硬件沙箱接受不安全设备或特权组")

with tempfile.TemporaryDirectory(prefix="adms-recordings-contract-") as temporary:
    directory = Path(temporary)
    source = directory / "conf.yml"
    output = directory / "framework.json"
    for threads, queued, accepted in [("8", "64", True), ("2", "4", True), ("0", "64", False),
                                      ("9", "64", False), ("65", "64", False), ("8", "0", False), ("8", "1025", False),
                                      ("true", "64", False), ("", "64", False)]:
        source.write_text(f"recordingsManager:\n  maxThreads: {threads}\n  maxQueuedJobs: {queued}\n")
        result = subprocess.run(["python3", str(renderer), "--config", str(source), "--output", str(output)],
                                capture_output=True, text=True, check=False)
        assert (result.returncode == 0) == accepted, (threads, queued)
        if not accepted:
            continue
        config = json.loads(output.read_text())
        assert config["maxThreads"] == int(threads)
        assert config["maxQueuedJobs"] == int(queued)
        assert config["policy"]["ingestSessionBytes"] == 5 * 1024 * 1024
        assert config["policy"]["ingestQueuePackets"] == 1024
        assert config["policy"]["tapSessionBytes"] == 256 * 1024
        for name in ("ffmpeg", "ffprobe"):
            config[name + "Path"] = str(tools / name)
        output.write_text(json.dumps(config))
        result = subprocess.run([str(binary), "--check"], cwd=root,
                                env=dict(os.environ, RECORDINGS_MANAGER_CONFIG=str(output)),
                                capture_output=True, text=True, timeout=15, check=True)
        assert json.loads(result.stdout) == {
            "phase": "framework", "maxThreads": int(threads), "maxQueuedJobs": int(queued),
        }
    for content in ["", "recordingsManager: {}\n", "recordingsManager:\n  maxThreads: 8\n",
                    "recordingsManager:\n  maxThreads: 8\n  maxThreads: 2\n  maxQueuedJobs: 64\n",
                    "recordingsManager:\n  maxThreads: 8\n  maxQueuedJobs: 64\n  unknown: 1\n",
                    "recordingsManager:\n  maxThreads: 8\n  maxQueuedJobs: 64\nrecordingsManager:\n"]:
        try:
            module.render(content)
        except ValueError:
            pass
        else:
            raise AssertionError("无效或重复配置未被拒绝")

storage = (root / "Plugins/storageExecutor/src/main.rs").read_text()
managed = module.render((root / "conf.yml").read_text())
assert managed["policy"]["ingestSessionBytes"] == 5242880
assert managed["policy"]["ingestGlobalBytes"] == 67108864
assert managed["policy"]["ingestQueuePackets"] == 1024
assert managed["policy"]["ingestBackpressureMs"] == 5000
assert "recordings_manager" not in storage, "StorageExecutor 不能实例化录像插件"
print("recordingsManager 独立配置、资源上限与内置工具检查通过")

# 真实管道探针：仅内存帧，拒绝落盘明文或使用 GPL 编码器。
ffmpeg = tools / "ffmpeg"
probe = subprocess.run([str(ffmpeg), "-buildconf"], capture_output=True, check=True, text=True)
assert "--disable-gpl" in probe.stdout + probe.stderr
assert "--disable-nonfree" in probe.stdout + probe.stderr
assert "--disable-x86asm" in probe.stdout + probe.stderr
assert "--disable-inline-asm" in probe.stdout + probe.stderr
encoded = subprocess.run([str(ffmpeg), "-hide_banner", "-loglevel", "error", "-f", "rawvideo",
                          "-pixel_format", "bgra", "-video_size", "64x64", "-framerate", "15", "-i", "pipe:0",
                          "-an", "-vf", "format=yuv420p", "-c:v", "libopenh264", "-threads:v", "1",
                          "-g", "30", "-bf", "0", "-video_track_timescale", "15000", "-movflags",
                          "+empty_moov+default_base_moof+frag_keyframe", "-f", "mp4", "pipe:1"],
                         input=bytes(64 * 64 * 4 * 31), capture_output=True, timeout=30, check=True)
assert b"ftyp" in encoded.stdout and b"moof" in encoded.stdout and b"mdat" in encoded.stdout
print("OpenH264 真实管道编码生成 fMP4 成功；无 GPU 环境的硬件分支未验证")

# 四协议共用的绘制层合同样本；真实远端协议样本仍须在部署验收阶段另外核验。
def instruction(opcode, *arguments):
    return (",".join(f"{len(value)}.{value}" for value in (opcode, *arguments)) + ";").encode()


def render_sample(sample):
    data = instruction("size", "0", "80", "40")
    data += instruction("rect", "0", "0", "0", "80", "40")
    data += instruction("cfill", "12", "0", "255", "0", "0", "255")
    data += instruction("sync", "1000", "1")
    data += instruction("mouse", "10", "10", "0", "1794934247244")
    data += instruction("mouse", "10", "10", "0", "0")
    data += instruction("sync", "3000", "1")
    data += instruction("size", "0", "160", "80")
    data += instruction("sync", "5000", "2")
    started = time.monotonic()
    rendered = subprocess.run([str(tools / "recordings-renderer"), "64", "64", "15"],
                              input=data, capture_output=True, timeout=30, check=True)
    assert len(rendered.stdout) % (64 * 64 * 4) == 0
    frames = len(rendered.stdout) // (64 * 64 * 4)
    assert 60 <= frames <= 62, (sample, frames)
    assert rendered.stdout[:4] == b"\x00\x00\x00\xff", "宽高比留黑边失败"
    middle = (32 * 64 + 32) * 4
    assert rendered.stdout[middle:middle + 4] == b"\x00\x00\xff\xff", "绘制颜色或通道错误"
    return sample, frames, round(time.monotonic() - started, 3)


with concurrent.futures.ThreadPoolExecutor(max_workers=2) as workers:
    for sample, frames, seconds in workers.map(render_sample, ("ssh", "telnet", "rdp", "vnc")):
        print(f"绘制合同样本 {sample}: frames={frames}, elapsed_seconds={seconds}")
invalid = subprocess.run([str(tools / "recordings-renderer"), "64", "64", "15"],
                         input=instruction("video", "0", "0", "video/mp4", "0"),
                         capture_output=True, timeout=10, check=False)
assert invalid.returncode != 0, "不支持的绘制指令被静默接受"
assert b"RM_UNSUPPORTED_OPCODE" in invalid.stderr

# 与 libguac guac_protocol_send_sync 保持同源形状；边界拒绝不能依赖 atoi 截断。
for arguments in [("1700000000000", "0"), (str(2**63 - 1), str(2**31 - 1))]:
    result = subprocess.run([str(tools / "recordings-renderer"), "64", "64", "15"],
                            input=instruction("sync", *arguments), capture_output=True,
                            timeout=10, check=False)
    assert result.returncode == 0, arguments
for arguments in [(), ("1000",), ("1000", "1", "2"), ("", "1"), ("-1", "1"),
                  (" 1", "1"), ("+1", "1"), ("1x", "1"), (str(2**63), "1"),
                  ("1", ""), ("1", "-1"), ("1", "1.5"), ("1", str(2**31))]:
    result = subprocess.run([str(tools / "recordings-renderer"), "64", "64", "15"],
                            input=instruction("sync", *arguments), capture_output=True,
                            timeout=10, check=False)
    assert result.returncode != 0, arguments

for arguments, accepted in [(("10", "20", "0", "1794934247244"), True),
                            (("-1", "20", "0", str(2**63 - 1)), True),
                            (("10", "20", "0", str(2**63)), False),
                            (("10", "20", "0", "-1"), False),
                            (("10", "20", "0", "bad"), False),
                            ((str(2**31), "20", "0", "1"), False)]:
    result = subprocess.run([str(tools / "recordings-renderer"), "64", "64", "15"],
                            input=instruction("mouse", *arguments), capture_output=True, timeout=10, check=False)
    assert (result.returncode == 0) == accepted, arguments
for opcode, arguments in [("name", ("1794934247244",)), ("ack", ("0", "1794934247244", "0")),
                          ("clipboard", ("0", "text/plain")), ("file", ("0", "application/octet-stream", "1794934247244"))]:
    result = subprocess.run([str(tools / "recordings-renderer"), "64", "64", "15"],
                            input=instruction(opcode, *arguments), capture_output=True, timeout=10, check=False)
    assert result.returncode == 0, opcode


def render_safety(data, reason=None):
    result = subprocess.run([str(tools / "recordings-renderer"), "64", "64", "15"],
                            input=data, capture_output=True, timeout=30, check=False)
    if reason is None:
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode > 0, (reason, result.returncode, result.stderr)
        assert reason.encode() in result.stderr, (reason, result.stderr)
    return result


# 上限必须在分配前生效；失败路径不能成为 SIGSEGV/SIGABRT。
for opcode, arguments, reason in [
        ("size", ("0", "16384", "16384"), "RM_BUFFER_SIZE_INVALID"),
        ("size", ("0", "16385", "1"), "RM_INVALID_ARGUMENT"),
        ("rect", ("-1", str(2**31 - 1), "0", "1", "1"), "RM_BUFFER_SIZE_INVALID"),
        ("rect", ("-1", "0", "0", "-1", "1"), "RM_BUFFER_SIZE_INVALID"),
        ("copy", ("-1", "0", "0", "16384", "16384", "12", "-1", "0", "0"),
         "RM_BUFFER_SIZE_INVALID"),
        ("cursor", ("0", "0", "-1", "0", "0", "16384", "16384"), "RM_BUFFER_SIZE_INVALID"),
        ("size", (str(-2**31), "1", "1"), "RM_INVALID_ARGUMENT"),
        ("dispose", ("0",), "RM_LAYER_INVALID"),
        ("move", ("1", "1", "0", "0", "0"), "RM_LAYER_CYCLE"),
        ("move", ("0", "1", "0", "0", "0"), "RM_LAYER_INVALID")]:
    render_safety(instruction(opcode, *arguments), reason)
render_safety(instruction("move", "1", "2", "0", "0", "0")
              + instruction("move", "2", "1", "0", "0", "0"), "RM_LAYER_CYCLE")
render_safety(b"".join(instruction("size", str(-index), "4096", "4096") for index in range(1, 5)),
              "RM_BUFFER_BUDGET_EXCEEDED")
# 释放/resize 需要归还记账；同一视频能重复改变尺寸。
render_safety((instruction("size", "-1", "4096", "4096")
               + instruction("size", "-1", "0", "0")) * 4)
render_safety(instruction("mouse", "10", "20", "0", "1000"))


# 长时间上传时没有图形更新是合法状态，回放时间轴仍应覆盖整个静止区间。
idle = render_safety(instruction("size", "0", "64", "64") + instruction("sync", "1000", "1")
                     + instruction("sync", "32000", "2"))
assert len(idle.stdout) == (31 * 15 + 1) * 64 * 64 * 4


def png_chunk(kind, body):
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


def png_image(width=1, height=1):
    return (b"\x89PNG\r\n\x1a\n"
            + png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + png_chunk(b"IDAT", zlib.compress(b"\0\xff\0\0")) + png_chunk(b"IEND", b""))


# 最小合法灰度 baseline JPEG；标准库生成，避免 CI 额外依赖 Pillow 或系统编码器。
def jpeg_image():
    def marker(kind, body):
        return b"\xff" + bytes([kind]) + struct.pack(">H", len(body) + 2) + body
    table = bytes([1] + [0] * 15) + b"\0"
    return (b"\xff\xd8" + marker(0xDB, b"\0" + bytes([16] * 64))
            + marker(0xC0, struct.pack(">BHHBBBB", 8, 1, 1, 1, 1, 0x11, 0))
            + marker(0xC4, b"\0" + table) + marker(0xC4, b"\x10" + table)
            + marker(0xDA, b"\x01\x01\0\0\x3f\0") + b"\x3f\xff\xd9")


def image_stream(mime, data, stream="0"):
    return (instruction("img", stream, "12", "0", mime, "0", "0")
            + instruction("blob", stream, base64.b64encode(data).decode()) + instruction("end", stream))


canvas = instruction("size", "0", "64", "64")
# 低 Z 的白底不能盖住前景；顶层的裁剪范围不能把画布另一端的光标裁掉。
def solid(layer, size, rgb):
    return (instruction("size", layer, size, size) + instruction("rect", layer, "0", "0", size, size)
            + instruction("cfill", "12", layer, *rgb, "255"))


# 先只反相一个白像素，再向右重叠复制。正序覆盖会把整行错误地涂黑。
transfer = (solid("0", "64", ("255", "255", "255"))
            + instruction("transfer", "0", "0", "0", "1", "1", "10", "0", "0", "0")
            + instruction("transfer", "0", "0", "0", "64", "1", "3", "0", "1", "0")
            + instruction("sync", "1000", "1"))
assert render_safety(transfer).stdout[:12] == bytes([0, 0, 0, 255] * 2 + [255] * 4)


layered = (canvas + solid("1", "64", ("255", "255", "255")) + instruction("move", "1", "0", "0", "0", "-1")
           + solid("2", "4", ("255", "0", "0")) + instruction("move", "2", "0", "0", "0", "1")
           + solid("-1", "1", ("0", "0", "255")) + instruction("cursor", "0", "0", "-1", "0", "0", "1", "1")
           + instruction("mouse", "32", "32") + instruction("sync", "1000", "1"))
composite = render_safety(layered).stdout
assert composite[:4] == bytes([0, 0, 255, 255])
cursor = (32 * 64 + 32) * 4
assert composite[cursor:cursor + 4] == bytes([255, 0, 0, 255])
worker = (root / "Plugins/recordingsManager/src/worker.rs").read_text()
probe_jpeg = re.search(r'const RENDERER_PROBE_JPEG: &str =\s*"([^"]+)";', worker).group(1)
assert base64.b64decode(probe_jpeg, validate=True) == jpeg_image(), "启动探针和绘制回归必须使用同一 JPEG"
for mime, image, pixel in [("image/jpeg", jpeg_image(), b"\x80\x80\x80\xff"),
                            ("image/png", png_image(), b"\0\0\xff\xff")]:
    rendered = render_safety(canvas + image_stream(mime, image) + instruction("sync", "1000", "1"))
    assert rendered.stdout[:4] == pixel, (mime, rendered.stdout[:4].hex())
    render_safety(canvas + image_stream(mime, image[:len(image) // 2]), "RM_IMAGE_DATA_INVALID")
render_safety(canvas + image_stream("image/png", png_image(16384, 16384)), "RM_BUFFER_SIZE_INVALID")
render_safety(canvas + image_stream("image/jpeg", b"invalid jpeg"), "RM_IMAGE_DATA_INVALID")
render_safety(canvas + image_stream("image/webp", b"invalid webp"), "RM_IMAGE_DATA_INVALID")
for malformed in ["!AAA", "AAAA=", "AA=A", "A===", "AB==", "AAA", "AAAA\n"]:
    render_safety(instruction("img", "0", "12", "0", "image/png", "0", "0")
                  + instruction("blob", "0", malformed), "RM_IMAGE_DATA_INVALID")
for truncated in [b"4", b"4.si", b"4.size,", instruction("sync", "1000", "1") + b"4"]:
    render_safety(truncated, "RM_PROTOCOL_INVALID")
render_safety(instruction("img", "0", "12", "0", "image/png", "0", "0"), "RM_IMAGE_DATA_INVALID")
render_safety(image_stream("image/unsupported", b"unrecognized"), "RM_IMAGE_DATA_INVALID")
# 并发文件/剪贴板流不参与画面；结束后同号可复用为图像流。
nonvisual = instruction("clipboard", "1023", "text/plain") + instruction("blob", "1023", "YWJj")
reused = image_stream("image/png", png_image(), "1023")
render_safety(canvas + nonvisual + instruction("body", "3", "640", "text/plain", "name")
              + instruction("end", "640") + instruction("end", "1023") + reused)
render_safety(instruction("end", "1024"), "RM_INVALID_ARGUMENT")
# 累计图像流上限不能只依赖单条 blob 的协议上限。
blob_bytes = 3072  # 单条指令保持在 libguac 的 8192 字节协议边界内。
blob = instruction("blob", "0", base64.b64encode(bytes(blob_bytes)).decode())
render_safety(instruction("img", "0", "12", "0", "image/png", "0", "0")
              + blob * (16 * 1024 * 1024 // blob_bytes + 1),
              "RM_IMAGE_DATA_TOO_LARGE")
# 正常流结束释放缓存，后续同号流不串数据。
render_safety(canvas + image_stream("image/png", png_image()) * 100 + instruction("sync", "1000", "1"))
print("renderer 正常 JPEG/PNG、动态尺寸、内存预算、图像流和图层环安全回归通过")

# 仅 CI 构建故障注入程序；生产 renderer 不包含注入开关。
base = root / "Plugins/baseConnection"
source = base / "src/guacenc"
flags = shlex.split(subprocess.check_output(
    ["pkg-config", "--cflags", "--libs", "cairo", "libjpeg", "libpng", "libwebp"], text=True))
with tempfile.TemporaryDirectory(prefix="adms-renderer-safety-") as temporary:
    harness = Path(temporary) / "renderer-safety"
    subprocess.run(["cc", "-std=c11", "-D_POSIX_C_SOURCE=200809L", "-Wall", "-Werror", "-O2",
                    "-I" + str(base), "-I" + str(base / "src/libguac"), "-I" + str(source),
                    "-I" + str(root / "Plugins/recordingsManager/.build/ffmpeg-8.0.3"),
                    str(root / ".gitlab/scripts/test-renderer-safety.c"),
                    *[str(source / (name + ".c")) for name in
                      ("buffer", "image-stream", "jpeg", "png", "webp", "log")],
                    *flags, "-L" + str(base / "src/libguac/.libs"), "-lguac",
                    "-Wl,-rpath," + str(base / "src/libguac/.libs"),
                    "-Wl,--wrap=PRIV_guac_mem_zalloc", "-Wl,--wrap=PRIV_guac_mem_alloc",
                    "-Wl,--wrap=PRIV_guac_mem_realloc", "-Wl,--wrap=cairo_image_surface_create_for_data",
                    "-o", str(harness)], check=True)
    subprocess.run([str(harness)], capture_output=True, check=True, timeout=10)
print("renderer 分配/Cairo 故障注入及负数图像流长度拒绝通过")
