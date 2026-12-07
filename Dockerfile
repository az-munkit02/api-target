FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py gen_spec.py ./
EXPOSE 8000
# Run with: docker run -p 8000:8000 vuln-api   (so host.docker.internal:8000 reaches it)
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
