FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends libgl1 libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
RUN pip install --no-cache-dir torch==2.5.1 torchvision==0.20.1 --index-url https://download.pytorch.org/whl/cpu
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

ENV YOLO_CONFIG_DIR=/tmp/ultralytics
RUN python -c "from ultralytics import YOLO; YOLO('yolov8n.pt')"
COPY detect.py worker.py ./

USER 65532
EXPOSE 9103
CMD ["python", "worker.py"]
