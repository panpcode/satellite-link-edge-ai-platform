import hashlib
import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass
class Detection:
    label: str
    confidence: float
    box: list[float]  # x1, y1, x2, y2 in pixels


class BadImage(Exception):
    pass


def object_path(uri: str, object_dir: Path) -> Path:
    if not uri.startswith("file://"):
        raise BadImage(f"unsupported object uri {uri!r}")
    path = Path(uri.removeprefix("file://")).resolve()
    if not path.is_relative_to(object_dir.resolve()):
        raise BadImage(f"{path} is outside {object_dir}")
    return path


def load_image(event: dict, object_dir: Path) -> bytes:
    path = object_path(event["object_uri"], object_dir)
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != event["sha256"]:
        raise BadImage(f"{path.name}: content does not match sha256 in event")
    return data


class YoloDetector:
    def __init__(self, weights: str, confidence: float):
        from ultralytics import YOLO

        self.model = YOLO(weights)
        self.name = Path(weights).stem
        self.confidence = confidence

    def __call__(self, image: bytes) -> tuple[list[Detection], tuple[int, int]]:
        import cv2
        import numpy as np

        img = cv2.imdecode(np.frombuffer(image, np.uint8), cv2.IMREAD_COLOR)
        if img is None:
            raise BadImage("could not decode image")
        r = self.model.predict(img, conf=self.confidence, verbose=False)[0]
        dets = [
            Detection(r.names[int(c)], round(float(p), 3), [round(float(v), 1) for v in xyxy])
            for xyxy, p, c in zip(r.boxes.xyxy.tolist(), r.boxes.conf.tolist(), r.boxes.cls.tolist())
        ]
        h, w = img.shape[:2]
        return dets, (w, h)


def analyse(event: dict, object_dir: Path, detector) -> dict:
    image = load_image(event, object_dir)
    start = time.perf_counter()
    dets, (w, h) = detector(image)
    ms = (time.perf_counter() - start) * 1000
    return {
        "sat_id": event["sat_id"],
        "seq": event["seq"],
        "sha256": event["sha256"],
        "capture_ts_ms": event["capture_ts_ms"],
        "object_uri": event["object_uri"],
        "model": detector.name,
        "inference_ms": round(ms, 1),
        "width": w,
        "height": h,
        "detections": [asdict(d) for d in dets],
    }


def encode(result: dict) -> bytes:
    return json.dumps(result, separators=(",", ":")).encode()
