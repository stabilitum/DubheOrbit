#!/usr/bin/env python3
"""仅 Linux CI：合成画面经 renderer、生产编码参数与 H.264 解码后核对每一行。"""
import base64
import json
import struct
import zlib
from pathlib import Path
import subprocess
import threading

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "Plugins/recordingsManager/bin"


def diagnose_stages():
    """只使用内存合成帧定位首次污染，不输出用户图像或子进程正文。"""
    width, height = 1280, 720
    source = instruction("size", "0", str(width), str(height))
    for band, value in enumerate((32, 96, 160, 224)):
        source += instruction("rect", "0", "0", str(band * height // 4), str(width), str(height // 4))
        source += instruction("cfill", "12", "0", str(value), str(value), str(value), "255")
    source += instruction("sync", "1000", "1")
    rendered = subprocess.run([str(TOOLS / "recordings-renderer"), str(width), str(height), "15"],
                              input=source, capture_output=True, timeout=20, check=True).stdout
    expected = b"".join(bytes((value, value, value, 255)) * (width * height // 4)
                        for value in (32, 96, 160, 224))
    print(json.dumps({"stage": "renderer-raw", "bytes": len(rendered),
                      "exact": rendered == expected}), flush=True)
    assert rendered == expected, "renderer 原始帧颜色或长度异常"
    prefix = [str(TOOLS / "ffmpeg"), "-hide_banner", "-loglevel", "error", "-nostdin",
              "-threads", "1", "-filter_threads", "1", "-filter_complex_threads", "1"]
    for label, extra in (("default", []), ("cpu-c", ["-cpuflags", "0"]),
                         ("bilinear", ["-sws_flags", "bilinear+accurate_rnd"])):
        result = subprocess.run(prefix + extra + ["-f", "rawvideo", "-pixel_format", "bgra",
            "-video_size", f"{width}x{height}", "-framerate", "15", "-i", "pipe:0",
            "-vf", "format=yuv420p", "-c:v", "rawvideo", "-threads:v", "1",
            "-pix_fmt", "yuv420p", "-f", "rawvideo", "pipe:1"],
            input=expected, capture_output=True, timeout=20, check=True).stdout
        chroma = result[width * height:]
        print(json.dumps({"stage": "bgra-to-i420", "variant": label, "bytes": len(result),
                          "chromaMin": min(chroma), "chromaMax": max(chroma),
                          "neutral": all(abs(value - 128) <= 1 for value in chroma)}), flush=True)
        assert len(result) == width * height * 3 // 2
        assert all(abs(value - 128) <= 1 for value in chroma), ("转换色度异常", label)
    i420 = b"".join(bytes((value,)) * (width * height // 4) for value in (43, 98, 153, 208))
    i420 += bytes((128,)) * (width * height // 2)
    media = subprocess.run(prefix + ["-f", "rawvideo", "-pixel_format", "yuv420p", "-video_size",
        f"{width}x{height}", "-framerate", "15", "-i", "pipe:0", "-c:v", "libopenh264",
        "-threads:v", "1", "-profile:v", "constrained_baseline", "-level:v", "31",
        "-b:v", "1500k", "-movflags", "+empty_moov+default_base_moof+frag_keyframe",
        "-f", "mp4", "pipe:1"], input=i420 * 3, capture_output=True, timeout=30, check=True).stdout
    decoded = subprocess.run(prefix + ["-i", "pipe:0", "-c:v", "rawvideo", "-threads:v", "1",
        "-pix_fmt", "yuv420p", "-f", "rawvideo", "pipe:1"],
        input=media, capture_output=True, timeout=20, check=True).stdout
    chroma = decoded[width * height:width * height * 3 // 2]
    print(json.dumps({"stage": "i420-openh264-roundtrip", "bytes": len(decoded),
                      "chromaMin": min(chroma), "chromaMax": max(chroma),
                      "neutral": all(abs(value - 128) <= 1 for value in chroma)}), flush=True)
    assert len(decoded) == len(i420) * 3
    assert all(abs(value - 128) <= 1 for value in chroma), "纯 I420 编码色度异常"


def instruction(opcode, *arguments):
    return (",".join(f"{len(value)}.{value}" for value in (opcode, *arguments)) + ";").encode()


def check_pixels(width, height):
    source = b""
    # 静态横向灰阶条和动态 resize，避免全黑样本让 YUV 平面错位蒙混过关。
    for second, (canvas_width, canvas_height) in enumerate(((1280, 720), (1920, 1080),
                                                          (2560, 1440), (640, 360), (1280, 720))):
        source += instruction("size", "0", str(canvas_width), str(canvas_height))
        for band, value in enumerate((0, 0, 0, 0)):
            top = canvas_height * band // 4
            bottom = canvas_height * (band + 1) // 4
            source += instruction("rect", "0", "0", str(top), str(canvas_width), str(bottom - top))
            source += instruction("cfill", "12", "0", str(value), str(value), str(value), "255")
        # 真实桌面通常用 img/blob/end 更新；用独立绘制的灰阶 PNG 覆盖中央采样线。
        def chunk(kind, data):
            return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
        pixels = b"".join(b"\0" + bytes([(32, 96, 160, 224)[y * 4 // canvas_height]]) * 32
                          for y in range(canvas_height))
        png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 32, canvas_height, 8, 0, 0, 0, 0))
               + chunk(b"IDAT", zlib.compress(pixels)) + chunk(b"IEND", b""))
        source += instruction("img", "0", "12", "0", "image/png", str(canvas_width // 2 - 16), "0")
        source += instruction("blob", "0", base64.b64encode(png).decode()) + instruction("end", "0")
        source += instruction("sync", str(1000 + second * 2000), str(second + 1))
    renderer = subprocess.Popen([str(TOOLS / "recordings-renderer"), str(width), str(height), "15"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    encoder = subprocess.Popen([str(TOOLS / "ffmpeg"), "-hide_banner", "-loglevel", "error", "-nostdin",
        "-threads", "1", "-filter_threads", "1", "-filter_complex_threads", "1",
        "-f", "rawvideo", "-pixel_format", "bgra", "-video_size", f"{width}x{height}",
        "-framerate", "15", "-i", "pipe:0", "-an",
        "-vf", "scale=in_range=full:out_range=limited:out_color_matrix=bt709,format=yuv420p",
        "-color_range", "tv", "-colorspace", "bt709", "-color_primaries", "bt709", "-color_trc", "iec61966-2-1",
        "-c:v", "libopenh264", "-threads:v", "1", "-profile:v", "constrained_baseline", "-level:v", "31",
        "-g", "30", "-bf", "0", "-b:v", "1500k", "-force_key_frames", "expr:gte(t,n_forced*2)",
        "-bsf:v", "h264_metadata=video_full_range_flag=0:colour_primaries=1:transfer_characteristics=13:matrix_coefficients=1",
        "-video_track_timescale", "15000", "-movflags", "+empty_moov+default_base_moof+frag_keyframe",
        "-f", "mp4", "pipe:1"], stdin=renderer.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    renderer.stdout.close()
    try:
        renderer.stdin.write(source)
        renderer.stdin.close()
        media, errors = encoder.communicate(timeout=90)
        assert encoder.returncode == 0, errors[:2048]
        assert renderer.wait(timeout=5) == 0, renderer.stderr.read()[:2048]
    finally:
        for process in (encoder, renderer):
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)

    decoder = subprocess.Popen([str(TOOLS / "ffmpeg"), "-hide_banner", "-loglevel", "error", "-nostdin",
        "-threads", "1", "-filter_threads", "1", "-i", "pipe:0", "-an", "-c:v", "rawvideo",
        "-threads:v", "1", "-f", "rawvideo", "-pix_fmt", "bgra", "pipe:1"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    feed_errors = []

    def feed():
        try:
            decoder.stdin.write(media)
            decoder.stdin.close()
        except OSError as error:
            feed_errors.append(str(error))

    feeder = threading.Thread(target=feed)
    feeder.start()
    frames = 0
    try:
        while True:
            frame = decoder.stdout.read(width * height * 4)
            if not frame:
                break
            assert len(frame) == width * height * 4, "解码尾帧截断"
            # 各行远离边界取样；紫绿条会立即表现为 RGB 分量不一致。
            for row in range(4, height - 4):
                if any(abs(row - height * band // 4) < 4 for band in (1, 2, 3)):
                    continue
                offset = (row * width + width // 2) * 4
                pixel = frame[offset:offset + 4]
                assert max(pixel[:3]) - min(pixel[:3]) <= 8, (width, height, frames, row, list(pixel))
                expected = (32, 96, 160, 224)[min(row * 4 // height, 3)]
                assert abs(pixel[0] - expected) <= 12, (width, height, frames, row, list(pixel), expected)
            frames += 1
        assert decoder.wait(timeout=10) == 0, decoder.stderr.read()[:2048]
        assert not feed_errors, feed_errors
        assert frames == 121, (width, height, frames)
    finally:
        if decoder.poll() is None:
            decoder.kill()
            decoder.wait(timeout=5)
        feeder.join(timeout=5)
    print(json.dumps({"stage": "renderer-pixels", "width": width, "height": height,
                      "frames": frames, "status": "success"}))


diagnose_stages()
for dimensions in ((1280, 720), (638, 358)):
    check_pixels(*dimensions)
