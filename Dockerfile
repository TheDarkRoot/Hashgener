FROM python:3.12-slim

LABEL org.opencontainers.image.title="Hashgener" \
      org.opencontainers.image.description="Unified hash generator, cracker and orchestrator" \
      org.opencontainers.image.source="https://github.com/TheDarkRoot/Hashgener" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"

WORKDIR /app
COPY . /app

# Install dependencies ahead of time so runs start instantly and work offline.
RUN pip install --no-cache-dir -r requirements.txt

ENTRYPOINT ["python3", "Hashgener.py"]
CMD ["--help"]
