FROM python:3.14.11-slim@sha256:f184ac0582d6fbb935f7398493e0e2dc0a378afb0ee0ce9fe9cf42529e419f76
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --no-deps -r requirements.txt && pip check && python -m pip uninstall -y pip && rm /usr/local/lib/python3.14/ensurepip/_bundled/pip-*.whl && mkdir /data && chown 10001 /data
COPY app.py policy.py dojo.py reports.py local_fields.py preview.py reconcile.py evidence.py ./
USER 10001
COPY preferences.py workspace.py results.py activity.py report_setup.py launcher_backup.py inbox.py ./
COPY static/ static/
COPY templates/ templates/
CMD ["python", "-B", "app.py"]
