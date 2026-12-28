FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
ENV SQLI_GUARD_DB=/data/sqli_guard.db
ENV SQLI_GUARD_SECRET=change-this-in-production
RUN mkdir -p /data
VOLUME ["/data"]
EXPOSE 5000
CMD ["python", "app.py"]
