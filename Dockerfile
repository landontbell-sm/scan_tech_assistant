FROM python:3.13-slim
ENV PYTHONUNBUFFERED=1
ENV GRADIO_ANALYTICS_ENABLED=False
# Resolve scan_tech_assistant imports to the source tree (where the prompts, templates and plugin_index.json live)
ENV PYTHONPATH=/app

WORKDIR /app

# Install apt dependencies
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    ripgrep \
    shellcheck \
    tar && \
    rm -rf /var/lib/apt/lists/*

# Install and extract the Nessus plugin archive
ADD https://storage.googleapis.com/secmet-public-archive/nessus_plugins.tar.gz /tmp/nessus_plugins.tar.gz
RUN mkdir -p /opt/nessus/lib/nessus/plugins/ && \
    tar -xzf /tmp/nessus_plugins.tar.gz -C /opt/nessus/lib/nessus/plugins/ && \
    rm /tmp/nessus_plugins.tar.gz

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Index the Nessus plugins by ID -> file path for fast lookup at runtime.
# Only the indexing modules are copied first so app changes don't trigger a re-index.
COPY scan_tech_assistant/__init__.py scan_tech_assistant/build_index.py scan_tech_assistant/nasl_regex.py scan_tech_assistant/
RUN python -m scan_tech_assistant.build_index

# Copy the rest of the app
COPY scan_tech_assistant/ scan_tech_assistant/

WORKDIR /app/scan_tech_assistant
ENV FEEDBACK_LOG=/data/feedback.jsonl
VOLUME /data
EXPOSE 8000

CMD ["python", "app.py"]
