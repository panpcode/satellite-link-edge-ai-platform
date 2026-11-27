import json
import logging
import os
import signal
from collections import Counter
from pathlib import Path

from prometheus_client import Counter as PCounter, Histogram, start_http_server

from detect import BadImage, YoloDetector, analyse, encode

log = logging.getLogger("vision-worker")

images = PCounter("vision_images_total", "Images processed by result.", ["result"])
detections = PCounter("vision_detections_total", "Detections by label.", ["label"])
inference = Histogram("vision_inference_seconds", "Model time per image.",
                      buckets=[0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5])


def main():
    from confluent_kafka import Consumer, Producer

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    brokers = os.environ.get("KAFKA_BROKERS", "localhost:19092")
    in_topic = os.environ.get("IN_TOPIC", "eo.downlink.v1")
    out_topic = os.environ.get("OUT_TOPIC", "eo.detections.v1")
    object_dir = Path(os.environ.get("OBJECT_DIR", "data/objects"))
    detector = YoloDetector(os.environ.get("MODEL", "yolov8n.pt"),
                            float(os.environ.get("CONFIDENCE", "0.25")))
    start_http_server(int(os.environ.get("METRICS_PORT", "9103")))

    consumer = Consumer({
        "bootstrap.servers": brokers,
        "group.id": "vision-worker",
        "auto.offset.reset": "earliest",
        "enable.auto.commit": False,
    })
    producer = Producer({"bootstrap.servers": brokers, "acks": "all", "enable.idempotence": True})
    consumer.subscribe([in_topic])

    running = True

    def stop(*_):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    log.info("consuming %s, model %s", in_topic, detector.name)

    while running:
        msg = consumer.poll(1.0)
        if msg is None:
            continue
        if msg.error():
            log.warning("kafka: %s", msg.error())
            continue
        try:
            event = json.loads(msg.value())
            result = analyse(event, object_dir, detector)
        except (BadImage, KeyError, ValueError, OSError) as e:
            # A bad event is logged and skipped so it cannot block the partition.
            images.labels("skipped").inc()
            log.warning("offset %d skipped: %s", msg.offset(), e)
            consumer.commit(msg, asynchronous=False)
            continue

        producer.produce(out_topic, key=result["sat_id"], value=encode(result))
        producer.flush(10)
        consumer.commit(msg, asynchronous=False)

        images.labels("ok").inc()
        inference.observe(result["inference_ms"] / 1000)
        counts = Counter(d["label"] for d in result["detections"])
        for label, n in counts.items():
            detections.labels(label).inc(n)
        log.info("%s seq=%d %s: %d detections in %.0f ms %s", result["sat_id"], result["seq"],
                 result["sha256"][:12], len(result["detections"]), result["inference_ms"], dict(counts))

    consumer.close()


if __name__ == "__main__":
    main()
