# Cross-built for arm64 under QEMU by homelab/scripts/build-push.sh, so
# everything here should install from a wheel rather than compile. See the
# note on psycopg[binary] in app/requirements.txt.
FROM python:3.13-slim

WORKDIR /app

COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

EXPOSE 8000

# One worker. The work per request is a single indexed Postgres lookup and
# unpacking ~2,000 records; on a Pi with four cores shared with the NFS server
# and the database itself, a second worker would compete for the same cores
# rather than add throughput.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
