# Central license server — vendor-side only.
# private_key.pem / server_cert.pem are NEVER baked into this image; they are
# mounted at runtime from a k8s Secret (see deployment.yaml). This keeps the
# private key out of the image layer history and out of any registry.
FROM python:3.12-slim

WORKDIR /app

COPY deploy/license-server/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY server/ server/

ENV LICENSE_DB_PATH=/data/license_server.db

EXPOSE 5000

CMD ["python", "server/license_server.py"]
