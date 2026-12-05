FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE lambda_function.py ./
COPY src/ ./src/
RUN pip install --no-cache-dir .
EXPOSE 8765
ENTRYPOINT ["policycortex-mcp"]
