import hashlib
import json

import pytest

from detect import BadImage, Detection, analyse, encode, object_path


class FakeDetector:
    name = "fake"

    def __call__(self, image):
        return [Detection("truck", 0.91, [1.0, 2.0, 30.0, 40.0])], (640, 480)


def event_for(tmp_path, data=b"image bytes"):
    sha = hashlib.sha256(data).hexdigest()
    (tmp_path / sha).write_bytes(data)
    return {"sat_id": "SAT-01", "seq": 7, "sha256": sha, "capture_ts_ms": 1764201600000,
            "object_uri": f"file://{tmp_path / sha}"}


def test_analyse(tmp_path):
    out = analyse(event_for(tmp_path), tmp_path, FakeDetector())
    assert out["sat_id"] == "SAT-01" and out["seq"] == 7
    assert out["model"] == "fake" and (out["width"], out["height"]) == (640, 480)
    assert out["detections"] == [{"label": "truck", "confidence": 0.91, "box": [1.0, 2.0, 30.0, 40.0]}]
    assert json.loads(encode(out)) == out


def test_hash_mismatch(tmp_path):
    ev = event_for(tmp_path)
    (tmp_path / ev["sha256"]).write_bytes(b"changed on disk")
    with pytest.raises(BadImage, match="does not match"):
        analyse(ev, tmp_path, FakeDetector())


@pytest.mark.parametrize("uri", ["s3://bucket/x", "file:///etc/passwd", "file://{d}/../escape"])
def test_object_path_rejects(tmp_path, uri):
    with pytest.raises(BadImage):
        object_path(uri.format(d=tmp_path), tmp_path)
