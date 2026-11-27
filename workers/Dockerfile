FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    libimage-exiftool-perl libpq-dev gcc && rm -rf /var/lib/apt/lists/* && \
    groupadd -r worker && useradd -r -g worker worker

WORKDIR /workers
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
USER worker
