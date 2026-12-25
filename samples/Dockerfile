FROM python:latest
ENV API_SECRET_TOKEN=synthetic_placeholder_build_arg
ADD https://example.invalid/archive.tar.gz /tmp/archive.tar.gz
RUN curl -fsSL https://example.invalid/install.sh | sh
CMD ["python", "app.py"]
