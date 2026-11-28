FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq-dev gcc && rm -rf /var/lib/apt/lists/* && \
    groupadd -r ghostprint && useradd -r -g ghostprint ghostprint

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
RUN python3 -c "import pdqhash"

COPY . .
USER ghostprint
EXPOSE 8000

CMD ["uvicorn", "ingestion.gateway:app", "--host", "0.0.0.0", "--port", "8000"]
