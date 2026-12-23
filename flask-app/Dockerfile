FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py ./
COPY templates ./templates
COPY static ./static
EXPOSE 5000
# Access log uses %(U)s (path only) instead of the default %(r)s request line,
# so OAuth query parameters such as ?code= and ?state= are never written to logs.
# Referer and user agent are also left out because they can carry the same values.
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", "--access-logfile", "-", "--access-logformat", "%(h)s %(t)s \"%(m)s %(U)s %(H)s\" %(s)s %(b)s %(L)ss", "--error-logfile", "-", "app:app"]
