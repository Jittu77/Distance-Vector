FROM alpine:latest

# Install Python, pip, and networking tools
RUN apk add --no-cache python3 py3-pip iproute2

WORKDIR /app

# Copy requirements and install them in a virtualenv only if needed.
COPY requirements.txt /app/requirements.txt
RUN python3 -m venv /opt/venv \
    && if [ -s /app/requirements.txt ]; then /opt/venv/bin/pip install --no-cache-dir -r /app/requirements.txt; fi

ENV PATH="/opt/venv/bin:${PATH}"

COPY router.py /app/router.py

CMD ["python3", "router.py"]
