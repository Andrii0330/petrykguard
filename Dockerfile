FROM node:22-alpine AS frontend-build
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SERVE_STATIC_FRONTEND=1 \
    PORT=7860

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY backend/app /app/backend/app
COPY data /app/data
COPY --from=frontend-build /build/frontend/dist /app/frontend/dist

EXPOSE 7860
CMD ["sh", "-c", "PYTHONPATH=/app/backend uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-7860}"]
