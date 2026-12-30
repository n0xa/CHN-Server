# Use Python 3.14 official image. Production-recommended line: bcrypt 5.x and
# the rest of the deps install from wheels on 3.13/3.14; uWSGI 2.0.31 (source
# only) compiles against 3.14. 3.15 kept as a fallback only.
FROM python:3.14-slim-bookworm

LABEL maintainer="n0xa"
LABEL name="chnserver"
LABEL version="2.3.0"
LABEL release="1"
LABEL summary="Community Honey Network Server - Modernized"
LABEL description="Multi-honeypot sensor management, uses a network of VMs and a centralized server for management."
LABEL authoritative-source-url="https://github.com/n0xa/CHN-Server"
LABEL changelog-url="https://github.com/n0xa/CHN-Server/commits/master"

VOLUME /tls

ENV TZ=America/New_York
ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

# Install system dependencies
RUN apt-get update \
    && apt-get install --no-install-recommends -y \
        gcc \
        git \
        nginx \
        redis-server \
        libsqlite3-dev \
        runit \
        python3-certbot-nginx \
        net-tools \
        jq \
        curl \
        libffi-dev \
        build-essential \
        pkg-config \
        libmaxminddb-dev \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /opt/requirements.txt
RUN python3 -m pip install --upgrade pip setuptools wheel \
 && python3 -m pip install -r /opt/requirements.txt

# Make Nginx directories
RUN mkdir -p /opt/www /etc/nginx /etc/nginx/sites-available /etc/nginx/sites-enabled /etc/pki/tls/certs /etc/pki/tls/private

# sites-enable link
RUN ln -sf /etc/nginx/sites-available/default /etc/nginx/sites-enabled/default

# Create vhost conf
COPY nginx_vhost.conf /etc/nginx/sites-available/default

# Create nginx server conf
COPY nginx.conf /etc/nginx/nginx.conf

# Create runit directories
RUN mkdir -p /etc/service/nginx /etc/service/uwsgi /etc/service/redis

# Local redis for Flask-Limiter storage (standalone deploys). Compose
# deployments point RATELIMIT_STORAGE_URI at the dedicated redis container.
COPY redis.run /etc/service/redis/run
RUN sed -i 's/\r$//' /etc/service/redis/run \
    && chmod 755 /etc/service/redis/run

# Create nginx runit conf
COPY nginx.run /etc/service/nginx/run
RUN sed -i 's/\r$//' /etc/service/nginx/run \
    && chmod 755 /etc/service/nginx/run

# Create uwsgi runit conf
COPY uwsgi.run /etc/service/uwsgi/run
RUN sed -i 's/\r$//' /etc/service/uwsgi/run \
    && chmod 755 /etc/service/uwsgi/run

# Create log file for uwsgi
RUN mkdir -p /var/log/mhn \
    && chown www-data /var/log/mhn \
    && chmod 0755 /var/log/mhn

# Create sqlite directory
RUN mkdir -p /opt/sqlite

# Link to hpfeeds in chnserver
RUN python3 -m pip install git+https://github.com/n0xa/hpfeeds3.git

# Link chnctl.py to bindir
RUN ln -s /opt/chnctl.py /usr/local/bin/chnctl

COPY . /opt/

ENTRYPOINT ["/usr/bin/runsvdir", "-P", "/etc/service"]
