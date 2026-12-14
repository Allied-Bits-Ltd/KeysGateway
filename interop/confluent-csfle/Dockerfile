# The Confluent Python client with the client-side field-level encryption rules, for the CSFLE interop run.
# Test tool only: nothing here is a gateway dependency, and nothing is installed on the host.
#   docker build -t kg-csfle-client:2.16.2 interop/confluent-csfle
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --disable-pip-version-check -r /app/requirements.txt \
 && pip freeze --disable-pip-version-check > /app/pip-freeze.txt
COPY csfle_interop.py /app/csfle_interop.py
USER 65534
ENTRYPOINT ["python", "-I", "/app/csfle_interop.py"]
