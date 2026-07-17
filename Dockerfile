FROM python:3.11-slim

LABEL maintainer="AACF Research Team"
LABEL description="Adaptive AI Containment Framework"

# System dependencies
RUN apt-get update && apt-get install -y \
    curl \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python dependencies first (Docker layer cache)
COPY pyproject.toml ./
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -e ".[dev]"

# Copy project
COPY . .

# Create necessary directories
RUN mkdir -p results logs

EXPOSE 8000 8501

CMD ["uvicorn", "aacf.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
