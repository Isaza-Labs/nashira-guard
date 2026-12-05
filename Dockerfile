# nashira-guard: the inline guard (default) or the session watch, stdlib Python only, no packages installed.
# Run read-only, as an unprivileged user, with all capabilities dropped. Config, secrets and data are mounted:
#   /config  guard.json or session-watch.json (see config/*.example.json)
#   /secrets owner-only files: Nashira webhook secret, Nashira login, admin-API role tokens, page-token secret
#   /data    blocks and records (the session watch reads the guard's records)
# The session watch: override the command with
#   python -u /app/session_watch.py --config /config/session-watch.json
FROM python:3.12-slim@sha256:2c941e860699f878900b0edc2403613c234d4b32eda3cc9fa7036991a2a63c4a

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN groupadd --system --gid 10001 guard && useradd --system --uid 10001 --gid guard --no-create-home --shell /usr/sbin/nologin guard
WORKDIR /app
COPY --chown=root:root --chmod=0444 guard/*.py /app/
USER 10001:10001
EXPOSE 8080 8767
CMD ["python", "-u", "/app/inline_guard.py", "--config", "/config/guard.json"]
