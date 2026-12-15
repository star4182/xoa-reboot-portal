FROM python:3.11-slim

WORKDIR /opt/xoa-portal

# 切换国内源以加速 apt 与 pip 安装，并安装 iputils-ping 供连通性探测
RUN sed -i 's/deb.debian.org/mirrors.aliyun.com/g; s/security.debian.org/mirrors.aliyun.com/g' /etc/apt/sources.list.d/debian.sources 2>/dev/null || true \
    && apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -i https://mirrors.aliyun.com/pypi/simple/ -r requirements.txt "gunicorn>=21.2.0"

COPY app.py config.example.json ./
COPY templates ./templates
COPY static ./static

RUN mkdir -p /opt/xoa-portal/data

ENV XOA_PORTAL_CONFIG=/opt/xoa-portal/config.json

EXPOSE 8090

CMD ["gunicorn", "-w", "1", "--threads", "16", "-b", "0.0.0.0:8090", "--timeout", "60", "app:app"]
