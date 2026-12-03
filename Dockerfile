FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt pyproject.toml README.md ./
COPY src/ ./src/
COPY rules/ ./rules/

RUN pip install --no-cache-dir -r requirements.txt && \
    pip install --no-cache-dir --no-deps .

ENTRYPOINT ["iam-pathfinder"]
CMD ["--help"]
