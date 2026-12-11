FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# shortcut: takes whatever fixes Debian has published today, so two builds of one commit can differ; drop it once the base image catches up.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app
WORKDIR /srv
COPY app.py .
USER 10001
EXPOSE 8080
CMD ["python", "app.py"]
