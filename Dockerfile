# Anipot sensor + console in one container. Build:  docker build -t anipot .
# Run:  docker run -d --restart unless-stopped -p 22:2222 -p 80:8080 -p 21:2121 -p 23:2323 -p 6379:6380 -p 445:4450 \
#         -p 127.0.0.1:8686:8686 -v anipot-data:/data -e ANIPOT_TOKEN=<a long random token> anipot
FROM python:3.12-slim
RUN useradd --create-home --uid 10001 anipot && mkdir /data && chown anipot /data
WORKDIR /app
COPY pyproject.toml README.md requirements.txt ./
COPY anipot ./anipot
RUN pip install --no-cache-dir .
USER anipot
VOLUME /data
EXPOSE 2222 8080 2121 2323 6380 4450 8686
# The sensor listens on high ports (no root needed); -p maps them to the standard ones. The console is token-protected.
ENTRYPOINT ["anipot"]
CMD ["start", "--log", "/data/events.jsonl", "--console-host", "0.0.0.0", "--quiet"]
