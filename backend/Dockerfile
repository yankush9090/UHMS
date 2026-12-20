FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

COPY backend/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r /tmp/requirements.txt && \
    rm -f /tmp/requirements.txt

COPY backend/ /app/

RUN addgroup --system uhms && adduser --system --ingroup uhms uhms && \
    chown -R uhms:uhms /app
USER uhms

EXPOSE 8000

CMD ["uvicorn", "services.base.main:app", "--host", "0.0.0.0", "--port", "8000"]
