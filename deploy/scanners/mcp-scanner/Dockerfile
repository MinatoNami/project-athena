FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    LITELLM_LOCAL_MODEL_COST_MAP=True

RUN pip install --no-compile "cisco-ai-mcp-scanner==4.8.9" \
    && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin scanner

USER 10001:10001
WORKDIR /tmp
ENTRYPOINT ["mcp-scanner"]
