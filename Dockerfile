FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
COPY tests ./tests
COPY accounts.example.yaml .env.example ./

RUN pip install --no-cache-dir ".[dev]"

EXPOSE 8765

CMD ["python", "-m", "mail_hub", "serve"]
