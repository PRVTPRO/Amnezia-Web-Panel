FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN mkdir -p /data /config && chown 65534:65534 /data && chmod 0700 /data
COPY worker/ /app/worker/
USER 65534:65534
EXPOSE 8443
VOLUME ["/data"]
ENTRYPOINT ["python", "-m", "worker"]
