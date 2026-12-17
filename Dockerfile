# 反诈链接体检 · 服务器版镜像（只用 Python 标准库，不需要 pip 安装任何依赖）
# 国内拉取 Docker Hub 慢/失败时，可以换成可用的镜像源，例如：
#   docker compose build --build-arg BASE_IMAGE=<你的镜像源>/library/python:3.12-slim
ARG BASE_IMAGE=python:3.12-slim
FROM ${BASE_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONIOENCODING=utf-8

WORKDIR /app
COPY linkguard_core ./linkguard_core
COPY server ./server
COPY web ./web
COPY config ./config

# 以非 root 用户运行
RUN useradd --system --uid 10001 --no-create-home linkguard
USER 10001

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4)" || exit 1

CMD ["python", "server/app.py", "--host", "0.0.0.0", "--port", "8080", "--config", "/app/config/site.json"]
